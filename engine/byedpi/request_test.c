#include "request.h"
#include "packets.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

struct bytes {
    unsigned char data[4096];
    size_t len;
};

static void put8(struct bytes *b, unsigned int value)
{
    b->data[b->len++] = (unsigned char)value;
}

static void put16(struct bytes *b, size_t value)
{
    put8(b, (unsigned int)(value >> 8));
    put8(b, (unsigned int)value);
}

static void put24(struct bytes *b, size_t value)
{
    put8(b, (unsigned int)(value >> 16));
    put16(b, value);
}

static void put_bytes(struct bytes *b, const void *data, size_t len)
{
    memcpy(b->data + b->len, data, len);
    b->len += len;
}

static void make_client_hello(struct bytes *handshake, const char *host)
{
    struct bytes body = { { 0 }, 0 };
    struct bytes extensions = { { 0 }, 0 };
    size_t host_len = strlen(host);

    put16(&body, 0x0303);
    for (size_t i = 0; i < 32; i++) {
        put8(&body, (unsigned int)i);
    }
    put8(&body, 0);             /* empty session id */
    put16(&body, 2);
    put16(&body, 0x1301);
    put8(&body, 1);
    put8(&body, 0);             /* null compression */

    put16(&extensions, 0);      /* server_name */
    put16(&extensions, 5 + host_len);
    put16(&extensions, 3 + host_len);
    put8(&extensions, 0);
    put16(&extensions, host_len);
    put_bytes(&extensions, host, host_len);

    /* An unknown extension verifies that the parser skips it safely. */
    put16(&extensions, 0x0017);
    put16(&extensions, 3);
    put8(&extensions, 1);
    put8(&extensions, 2);
    put8(&extensions, 3);

    put16(&body, extensions.len);
    put_bytes(&body, extensions.data, extensions.len);

    put8(handshake, 1);         /* ClientHello */
    put24(handshake, body.len);
    put_bytes(handshake, body.data, body.len);
}

static void make_record(struct bytes *out, const unsigned char *data,
        size_t len, unsigned int minor)
{
    put8(out, 0x16);
    put8(out, 3);
    put8(out, minor);
    put16(out, len);
    put_bytes(out, data, len);
}

/* Add the ECH layout used by the legacy resize_ech_ext path.  Keeping this
 * fixture separate leaves the ordinary parser fixtures unchanged. */
static int add_ech_extension(struct bytes *handshake)
{
    static const unsigned char extension[] = {
        0xfe, 0x0d, 0x00, 0x10,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        'A', 'B', 'C', 'D', 0x00, 0x02, 'x', 'y',
    };
    if (handshake->len < 4 + 35) {
        return -1;
    }
    size_t pos = 4 + 34;
    size_t sid_len = handshake->data[pos++];
    if (sid_len > handshake->len - pos) {
        return -1;
    }
    pos += sid_len;
    if (handshake->len - pos < 2) {
        return -1;
    }
    size_t cipher_len = ((size_t)handshake->data[pos] << 8)
        | handshake->data[pos + 1];
    pos += 2;
    if (cipher_len > handshake->len - pos) {
        return -1;
    }
    pos += cipher_len;
    if (pos >= handshake->len) {
        return -1;
    }
    size_t compression_len = handshake->data[pos++];
    if (compression_len > handshake->len - pos
            || handshake->len - pos < 2) {
        return -1;
    }
    pos += compression_len;
    size_t extensions_len_pos = pos;
    size_t extensions_len = ((size_t)handshake->data[pos] << 8)
        | handshake->data[pos + 1];
    pos += 2;
    if (extensions_len != handshake->len - pos
            || handshake->len + sizeof(extension) > sizeof(handshake->data)) {
        return -1;
    }
    size_t extension_pos = handshake->len;
    memcpy(handshake->data + extension_pos, extension, sizeof(extension));
    handshake->len += sizeof(extension);
    size_t new_extensions_len = extensions_len + sizeof(extension);
    handshake->data[extensions_len_pos] = (unsigned char)(new_extensions_len >> 8);
    handshake->data[extensions_len_pos + 1] = (unsigned char)new_extensions_len;
    size_t body_len = handshake->len - 4;
    handshake->data[1] = (unsigned char)(body_len >> 16);
    handshake->data[2] = (unsigned char)(body_len >> 8);
    handshake->data[3] = (unsigned char)body_len;
    return 0;
}

static int check_host(const struct bytes *stream, const char *expected)
{
    char host[256];
    size_t first = 0, end = 0, middle = 0;
    int len = tls_client_hello_host((const char *)stream->data, stream->len,
        host, sizeof(host), &first, &end, &middle);
    CHECK(len == (int)strlen(expected));
    CHECK(strcmp(host, expected) == 0);
    CHECK(first < stream->len && end <= stream->len && first < end);
    CHECK(middle >= first && middle < end);
    CHECK(stream->data[first] == (unsigned char)expected[0]);
    CHECK(stream->data[end - 1] == (unsigned char)expected[strlen(expected) - 1]);
    return 0;
}

static int test_client_hello(void)
{
    static const char host[] = "rr---sn-googlevideo.com";
    struct bytes handshake = { { 0 }, 0 };
    struct bytes stream = { { 0 }, 0 };
    make_client_hello(&handshake, host);
    make_record(&stream, handshake.data, handshake.len, 1);

    CHECK(tls_client_hello_status((const char *)stream.data, 0) == 0);
    for (size_t n = 1; n < stream.len; n++) {
        CHECK(tls_client_hello_status((const char *)stream.data, n) == 0);
    }
    CHECK(tls_client_hello_status((const char *)stream.data, stream.len) == 1);
    CHECK(check_host(&stream, host) == 0);

    /* Every possible handshake split, including splits inside SNI. */
    for (size_t cut = 1; cut < handshake.len; cut++) {
        struct bytes fragmented = { { 0 }, 0 };
        make_record(&fragmented, handshake.data, cut, 1);
        make_record(&fragmented, handshake.data + cut,
            handshake.len - cut, 3);
        CHECK(tls_client_hello_status((const char *)fragmented.data,
            fragmented.len) == 1);
        CHECK(check_host(&fragmented, host) == 0);
        size_t first_host = 0, end_host = 0, mid_host = 0;
        char parsed_host[256];
        int host_len = tls_client_hello_host((const char *)fragmented.data,
            fragmented.len, parsed_host, sizeof(parsed_host),
            &first_host, &end_host, &mid_host);
        CHECK(host_len == (int)strlen(host));
        CHECK(strcmp(parsed_host, host) == 0);
        for (int i = 0; i < host_len; i++) {
            int mapped = tls_client_hello_host_at((const char *)fragmented.data,
                fragmented.len, (size_t)i);
            CHECK(mapped >= 0);
            CHECK(fragmented.data[mapped] == (unsigned char)host[i]);
        }
        CHECK(tls_client_hello_host_at((const char *)fragmented.data,
            fragmented.len, (size_t)host_len) == (int)end_host);
        CHECK(tls_client_hello_host_at((const char *)fragmented.data,
            fragmented.len, (size_t)host_len + 1) < 0);
        for (size_t n = 1; n < fragmented.len; n++) {
            CHECK(tls_client_hello_status((const char *)fragmented.data, n) == 0);
        }
    }

    struct bytes bad = stream;
    bad.data[3] = 0xff;
    bad.data[4] = 0xff;
    CHECK(tls_client_hello_status((const char *)bad.data, bad.len) == 0);
    bad = stream;
    bad.data[5] = 2;
    CHECK(tls_client_hello_status((const char *)bad.data, bad.len) == -1);
    CHECK(tls_client_hello_host((const char *)bad.data, bad.len,
        (char[256]){0}, 256, 0, 0, 0) == 0);
    return 0;
}

static int test_tls_record_insert_guard(void)
{
    struct bytes stream = { { 0 }, 0 };
    unsigned char payload[10] = { 0 };
    make_record(&stream, payload, sizeof(payload), 1);
    make_record(&stream, payload, sizeof(payload), 3);
    struct bytes original = stream;

    /* The requested offset is beyond the first record but inside the
     * buffered stream.  It must be rejected without growing the packet. */
    CHECK(part_tls((char *)stream.data, sizeof(stream.data),
        (ssize_t)stream.len, 20) == 0);
    CHECK(memcmp(stream.data, original.data, stream.len) == 0);
    return 0;
}

static int check_http(const char *request, const char *expected, uint16_t port)
{
    char *host = 0;
    uint16_t actual_port = 0;
    int len = parse_http(request, strlen(request), &host, &actual_port);
    CHECK(len == (int)strlen(expected));
    CHECK(host != 0);
    CHECK(memcmp(host, expected, (size_t)len) == 0);
    CHECK(actual_port == port);
    return 0;
}

static int test_http(void)
{
    CHECK(check_http("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
        "example.com", 8080) == 0);
    CHECK(check_http("GET / HTTP/1.1\nhOsT: example.com \n\n",
        "example.com", 80) == 0);
    CHECK(check_http("GET / HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
        "::1", 443) == 0);
    CHECK(check_http("GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n",
        "::1", 80) == 0);

    const char *invalid[] = {
        "GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: :80\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com:70000\r\n\r\n",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
        char *host = 0;
        CHECK(parse_http(invalid[i], strlen(invalid[i]), &host, 0) == 0);
    }

    CHECK(client_request_status("", 0) == REQUEST_WAIT);
    CHECK(client_request_status("G", 1) == REQUEST_WAIT);
    CHECK(client_request_status("GET", 3) == REQUEST_WAIT);
    const char *partial = "GET / HTTP/1.1\r\nHost: x\r\n";
    const char *complete = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    CHECK(client_request_status(partial, strlen(partial)) == REQUEST_WAIT);
    CHECK(client_request_status(complete, strlen(complete)) == REQUEST_READY);
    CHECK(client_request_status("XYZ", 3) == REQUEST_UNKNOWN);
    return 0;
}

static int test_tls_modification_guards(void)
{
    static const char host[] = "rr---sn-googlevideo.com";
    struct bytes handshake = { { 0 }, 0 };
    struct bytes stream = { { 0 }, 0 };
    make_client_hello(&handshake, host);
    make_record(&stream, handshake.data, handshake.len, 1);

    struct bytes modified = { { 0 }, 0 };
    modified.len = stream.len;
    memcpy(modified.data, stream.data, stream.len);
    CHECK(change_tls_sni("www.microsoft.com", (char *)modified.data,
        (ssize_t)modified.len, (ssize_t)modified.len) == 0);
    char parsed[256];
    CHECK(tls_client_hello_host((const char *)modified.data, modified.len,
        parsed, sizeof(parsed), 0, 0, 0) == (int)strlen("www.microsoft.com"));
    CHECK(strcmp(parsed, "www.microsoft.com") == 0);

    struct bytes bad = stream;
    bad.data[3] = 0xff;
    bad.data[4] = 0xff;
    CHECK(change_tls_sni("www.microsoft.com", (char *)bad.data,
        (ssize_t)bad.len, (ssize_t)bad.len) == -1);

    struct bytes multi = { { 0 }, 0 };
    size_t cut = handshake.len / 2;
    make_record(&multi, handshake.data, cut, 1);
    make_record(&multi, handshake.data + cut, handshake.len - cut, 3);
    CHECK(change_tls_sni("www.microsoft.com", (char *)multi.data,
        (ssize_t)multi.len, (ssize_t)multi.len) == -1);

    char long_host[300];
    memset(long_host, 'a', sizeof(long_host) - 1);
    long_host[sizeof(long_host) - 1] = '\0';
    struct bytes unchanged = stream;
    CHECK(change_tls_sni(long_host, (char *)unchanged.data,
        (ssize_t)unchanged.len, (ssize_t)unchanged.len) == -1);
    CHECK(memcmp(unchanged.data, stream.data, stream.len) == 0);
    return 0;
}

static int test_tls_modification_ech_resize(void)
{
    struct bytes handshake = { { 0 }, 0 };
    struct bytes stream = { { 0 }, 0 };
    make_client_hello(&handshake, "rr---sn-googlevideo.com");
    CHECK(add_ech_extension(&handshake) == 0);
    make_record(&stream, handshake.data, handshake.len, 1);

    const size_t targets[] = { stream.len, stream.len - 20, stream.len - 48 };
    int successful = 0;
    for (size_t i = 0; i < ARRAY_SIZE(targets); i++) {
        size_t target = targets[i];
        unsigned char *modified = malloc(stream.len);
        CHECK(modified != NULL);
        memcpy(modified, stream.data, stream.len);
        int result = change_tls_sni("a", (char *)modified,
            (ssize_t)stream.len, (ssize_t)target);
        if (i == 0) {
            CHECK(result == 0);
        }
        if (result == 0) {
            size_t record_len = ((size_t)modified[3] << 8) | modified[4];
            char parsed[256] = { 0 };
            CHECK(record_len + 5 == target);
            CHECK(tls_client_hello_status((const char *)modified, target) == 1);
            CHECK(tls_client_hello_host((const char *)modified, target,
                parsed, sizeof(parsed), 0, 0, 0) == 1);
            CHECK(strcmp(parsed, "a") == 0);
            successful = 1;
        }
        else {
            CHECK(memcmp(modified, stream.data, stream.len) == 0);
        }
        free(modified);
    }
    /* The same-size case shrinks SNI and grows ECH/padding to reuse the
     * freed space; it must not merely return an unchanged packet. */
    CHECK(successful);
    return 0;
}

int main(void)
{
    if (test_client_hello() || test_tls_record_insert_guard() || test_http()
            || test_tls_modification_guards() || test_tls_modification_ech_resize()) {
        return 1;
    }
    puts("request parser tests: OK");
    return 0;
}
