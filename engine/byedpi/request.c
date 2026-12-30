#include "request.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "packets.h"

/* ClientHello с пост-квантовыми расширениями может быть большим. */
#define TLS_CH_MAX (128 * 1024)
#define HTTP_HEADER_MAX (128 * 1024)

static uint16_t get16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get24(const unsigned char *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

/*
 * Сканирует record layer, не предполагая, что handshake находится в одном
 * record. got — все байты handshake, включая его четырёхбайтовый header.
 */
static int tls_ch_scan(const char *buffer, size_t size, size_t *expected_out)
{
    const unsigned char *data = (const unsigned char *)buffer;
    size_t pos = 0, got = 0, expected = 0;
    unsigned char header[4];

    if (!data || !size) {
        return 0;
    }
    if (data[0] != 0x16) {
        return -1;
    }

    while (pos < size) {
        if (size - pos < 5) {
            return 0;
        }
        if (data[pos] != 0x16 || data[pos + 1] != 3) {
            return -1;
        }
        size_t record_len = get16(data + pos + 3);
        if (record_len > size - pos - 5) {
            return 0;
        }
        size_t end = pos + 5 + record_len;
        while (pos + 5 < end) {
            unsigned char byte = data[pos + 5];
            if (got < 4) {
                header[got] = byte;
            }
            got++;
            pos++;
            if (got == 4) {
                if (header[0] != 1) {
                    return -1;
                }
                expected = 4 + (size_t)get24(header + 1);
                if (expected < 4 || expected > TLS_CH_MAX) {
                    return -1;
                }
            }
            if (expected && got >= expected) {
                if (expected_out) {
                    *expected_out = expected;
                }
                return 1;
            }
        }
        pos = end;
    }
    return 0;
}


int tls_client_hello_status(const char *buffer, size_t size)
{
    return tls_ch_scan(buffer, size, NULL);
}


/* Копирует handshake и одновременно сохраняет отображение в TCP-поток. */
static int tls_ch_copy(const char *buffer, size_t size, size_t expected,
        unsigned char *handshake, size_t *map)
{
    const unsigned char *data = (const unsigned char *)buffer;
    size_t pos = 0, got = 0;

    while (got < expected) {
        if (size - pos < 5 || data[pos] != 0x16 || data[pos + 1] != 3) {
            return 0;
        }
        size_t record_len = get16(data + pos + 3);
        if (record_len > size - pos - 5) {
            return 0;
        }
        size_t end = pos + 5 + record_len;
        while (pos + 5 < end && got < expected) {
            handshake[got] = data[pos + 5];
            map[got] = pos + 5;
            got++;
            pos++;
        }
        pos = end;
    }
    return got == expected;
}


static int tls_ch_map(const char *buffer, size_t size,
        unsigned char **handshake_out, size_t **map_out, size_t *expected_out)
{
    size_t expected = 0;
    if (tls_ch_scan(buffer, size, &expected) != 1) {
        return 0;
    }
    unsigned char *handshake = malloc(expected);
    size_t *map = malloc(expected * sizeof(*map));
    if (!handshake || !map) {
        free(handshake);
        free(map);
        return 0;
    }
    if (!tls_ch_copy(buffer, size, expected, handshake, map)) {
        free(handshake);
        free(map);
        return 0;
    }
    *handshake_out = handshake;
    *map_out = map;
    *expected_out = expected;
    return 1;
}


int tls_client_hello_host(const char *buffer, size_t size,
        char *host, size_t host_cap,
        size_t *host_pos, size_t *host_end_pos, size_t *host_mid_pos)
{
    size_t expected = 0;
    if (!host || host_cap < 2 || tls_ch_scan(buffer, size, &expected) != 1) {
        return 0;
    }

    unsigned char *handshake = malloc(expected);
    size_t *map = malloc(expected * sizeof(*map));
    if (!handshake || !map) {
        free(handshake);
        free(map);
        return 0;
    }
    memset(handshake, 0, expected);
    if (!tls_ch_copy(buffer, size, expected, handshake, map)) {
        free(handshake);
        free(map);
        return 0;
    }

    /* handshake+4 — body ClientHello; expected включает handshake header. */
    const unsigned char *body = handshake + 4;
    size_t body_len = expected - 4, pos = 0;
    int result = 0;

    if (body_len < 35) {
        goto done;
    }
    pos = 34;                         /* legacy_version + random */
    size_t sid_len = body[pos++];
    if (sid_len > body_len - pos) {
        goto done;
    }
    pos += sid_len;

    if (body_len - pos < 2) {
        goto done;
    }
    size_t cipher_len = get16(body + pos);
    pos += 2;
    if (cipher_len > body_len - pos) {
        goto done;
    }
    pos += cipher_len;

    if (pos >= body_len) {
        goto done;
    }
    size_t compression_len = body[pos++];
    if (compression_len > body_len - pos) {
        goto done;
    }
    pos += compression_len;

    if (body_len - pos < 2) {
        goto done;
    }
    size_t extensions_len = get16(body + pos);
    pos += 2;
    if (extensions_len > body_len - pos) {
        goto done;
    }
    size_t extensions_end = pos + extensions_len;

    while (pos + 4 <= extensions_end) {
        uint16_t type = get16(body + pos);
        size_t ext_len = get16(body + pos + 2);
        pos += 4;
        if (ext_len > extensions_end - pos) {
            goto done;
        }
        size_t ext_start = pos;
        const unsigned char *ext = body + pos;

        if (type == 0 && ext_len >= 2) {
            size_t list_len = get16(ext);
            if (list_len <= ext_len - 2) {
                size_t list_end = 2 + list_len, q = 2;
                while (q + 3 <= list_end) {
                    uint8_t name_type = ext[q];
                    size_t name_len = get16(ext + q + 1);
                    q += 3;
                    if (name_len > list_end - q) {
                        break;
                    }
                    if (name_type == 0 && name_len > 0 && name_len < host_cap) {
                        size_t relative = ext_start + q;
                        size_t map_pos = 4 + relative;
                        if (map_pos + name_len <= expected) {
                            for (size_t i = 0; i < name_len; i++) {
                                host[i] = (char)buffer[map[map_pos + i]];
                            }
                            host[name_len] = '\0';
                            if (host_pos) *host_pos = map[map_pos];
                            if (host_end_pos) *host_end_pos = map[map_pos + name_len - 1] + 1;
                            if (host_mid_pos) *host_mid_pos = map[map_pos + name_len / 2];
                            result = (int)name_len;
                            goto done;
                        }
                    }
                    q += name_len;
                }
            }
        }
        pos += ext_len;
    }

done:
    free(handshake);
    free(map);
    return result;
}


int tls_client_hello_host_at(const char *buffer, size_t size, size_t host_index)
{
    char host[256];
    size_t first = 0, end = 0, middle = 0;
    int len = tls_client_hello_host(buffer, size,
        host, sizeof(host), &first, &end, &middle);
    if (len <= 0 || host_index > (size_t)len) {
        return -1;
    }
    if (host_index == (size_t)len) {
        return (int)end;
    }
    if (end == first + (size_t)len) {
        return (int)(first + host_index);
    }

    /* The host crosses record headers. Reuse the handshake map to translate
     * a host-relative index instead of adding it to a stream offset. */
    unsigned char *handshake = 0;
    size_t *map = 0, expected = 0;
    if (!tls_ch_map(buffer, size, &handshake, &map, &expected)) {
        return -1;
    }
    size_t start = expected;
    for (size_t i = 0; i < expected; i++) {
        if (map[i] == first) {
            start = i;
            break;
        }
    }
    int result = -1;
    if (start != expected && start + host_index < expected) {
        result = (int)map[start + host_index];
    }
    free(handshake);
    free(map);
    return result;
}


static int http_method_prefix(const unsigned char *data, size_t size)
{
    static const char *methods[] = {
        "HEAD", "GET", "POST", "PUT", "DELETE",
        "OPTIONS", "CONNECT", "TRACE", "PATCH", NULL
    };
    for (size_t i = 0; methods[i]; i++) {
        size_t len = strlen(methods[i]);
        size_t compared = size < len ? size : len;
        if (memcmp(data, methods[i], compared) == 0) {
            return size < len ? 1 : 2;
        }
    }
    return 0;
}


static int http_headers_complete(const unsigned char *data, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        if (data[i] == '\n') {
            if (i + 1 < size && data[i + 1] == '\n') {
                return 1;
            }
            if (i + 2 < size && data[i + 1] == '\r' && data[i + 2] == '\n') {
                return 1;
            }
        }
    }
    return 0;
}


int client_request_status(const char *buffer, size_t size)
{
    const unsigned char *data = (const unsigned char *)buffer;
    if (!data || !size) {
        return REQUEST_WAIT;
    }

    if (data[0] == 0x16) {
        int status = tls_client_hello_status(buffer, size);
        if (status == 1) {
            return REQUEST_READY;
        }
        if (status == 0) {
            return REQUEST_WAIT;
        }
        return REQUEST_UNKNOWN;
    }

    int method = http_method_prefix(data, size);
    if (!method) {
        return REQUEST_UNKNOWN;
    }
    if (method == 1) {
        return REQUEST_WAIT;
    }
    if (http_headers_complete(data, size)) {
        return REQUEST_READY;
    }
    if (size >= HTTP_HEADER_MAX) {
        return REQUEST_UNKNOWN;
    }
    return REQUEST_WAIT;
}
