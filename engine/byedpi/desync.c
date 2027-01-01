#define _GNU_SOURCE

#include "desync.h"

#include <stdio.h>
#include <string.h>

#ifndef _WIN32
    #include <unistd.h>
    #include <time.h>
    #include <sys/time.h>
    #include <sys/socket.h>
    #include <sys/mman.h>
    #include <sys/ioctl.h>
    #include <time.h>
    #include <arpa/inet.h>
    #include <fcntl.h>
    
    #ifndef __linux__
    #include <netinet/tcp.h>
    #else
    #include <linux/tcp.h>
    #include <linux/filter.h>
    #include <linux/sockios.h>
    #endif
#else
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <mswsock.h>
#endif

#include "packets.h"
#include "request.h"
#include "error.h"

#define DEFAULT_TTL 8
#define ERR_WAIT -12


int setttl(int fd, int ttl)
{
    int ret6 = setsockopt(fd, IPPROTO_IPV6,
        IPV6_UNICAST_HOPS, (char *)&ttl, sizeof(ttl));
    int ret4 = setsockopt(fd, IPPROTO_IP, 
        IP_TTL, (char *)&ttl, sizeof(ttl));
    
    if (ret4 && ret6) {
        uniperror("setttl");
        return -1;
    }
    return 0;
}


#ifdef __linux__
static int drop_sack(int fd)
{
    struct sock_filter code[] = {
        { 0x30, 0, 0, 0x0000000c },
        { 0x74, 0, 0, 0x00000004 },
        { 0x35, 0, 3, 0x0000000b },
        { 0x30, 0, 0, 0x00000022 },
        { 0x15, 0, 1, 0x00000005 },
        { 0x6,  0, 0, 0x00000000 },
        { 0x6,  0, 0, 0x00040000 },
    };
    struct sock_fprog bpf = {
        .len = sizeof(code)/sizeof(*code),
        .filter = code
    };
    if (setsockopt(fd, SOL_SOCKET, 
            SO_ATTACH_FILTER, (char *)&bpf, sizeof(bpf)) == -1) {
        uniperror("setsockopt SO_ATTACH_FILTER");
        return -1;
    }
    return 0;
}


/* SIOCOUTQNSD is write_seq - snd_nxt: bytes written but not yet handed
 * to the IP layer.  Prefer it over TCP_INFO; Android and restricted
 * containers can deny the ioctl, so retain the TCP_INFO fallback. */
static int sock_unsent_bytes(int sfd, unsigned int *value)
{
    #ifdef SIOCOUTQNSD
    int n = 0;
    if (ioctl(sfd, SIOCOUTQNSD, &n) == 0) {
        *value = (unsigned int)n;
        return 0;
    }
    #endif
    /* Older kernels and seccomp profiles may not implement this ioctl.
     * TCP_INFO is the portable fallback; if both queries fail, the caller
     * conservatively keeps the fake page alive. */
    struct tcp_info tcpi;
    socklen_t ts = sizeof(tcpi);
    memset(&tcpi, 0, sizeof(tcpi));
    if (getsockopt(sfd, IPPROTO_TCP, TCP_INFO, (char *)&tcpi, &ts) < 0) {
        uniperror("getsockopt TCP_INFO");
        return -1;
    }
    if (ts < offsetof(struct tcp_info, tcpi_notsent_bytes)
            + sizeof(tcpi.tcpi_notsent_bytes)) {
        LOG(LOG_E, "tcpi_notsent_bytes not provided\n");
        return -1;
    }
    *value = tcpi.tcpi_notsent_bytes;
    return 0;
}


static bool sock_has_notsent(int sfd)
{
    unsigned int unsent = 0;
    /* An unknown queue state is not permission to overwrite a page which
     * the kernel can still transmit.  The caller treats this as busy. */
    if (sock_unsent_bytes(sfd, &unsent) < 0) {
        return true;
    }
    return unsent != 0;
}


static char *alloc_pktd(size_t n)
{
    /* The socket send queue can retain references to these pages.  A
     * shared anonymous mapping also prevents a later fork from leaving
     * the kernel reference on a private copy containing fake bytes. */
    char *p = mmap(0, n, PROT_WRITE | PROT_READ, MAP_SHARED | MAP_ANONYMOUS, 0, 0);
    return p == MAP_FAILED ? 0 : p;
}
#else
#define sock_has_notsent(sfd) 0

#define alloc_pktd(n) malloc(n)
#endif

#ifdef __linux__
#define free_pktd(p, n) munmap((p), (n))
#else
#define free_pktd(p, n) free(p)
#endif


/* Linux keeps a successfully spliced packet alive until restore_state().
 * If no send was registered (including a zero-length fake), release it here. */
static void release_tcp_fake(struct eval *val, struct packet pkt)
{
    ssize_t allocation = pkt.alloc_size > 0 ? pkt.alloc_size : pkt.size;
    if (pkt.data && allocation <= 0) {
        return;
    }
    #ifdef __linux__
    if (val->restore_fake_base != pkt.data && pkt.data) {
        free_pktd(pkt.data, (size_t)allocation);
    }
    #else
    (void)val;
    if (pkt.data) {
        free_pktd(pkt.data, (size_t)allocation);
    }
    #endif
}


static struct packet get_tcp_fake(const char *buffer, ssize_t n,
        struct proto_info *info, const struct desync_params *opt)
{
    struct packet pkt = { 0 };
    if (opt->fake_data.data) {
        pkt = opt->fake_data;
    }
    else {
        if (!info->type) {
            if (is_tls_chello(buffer, n)) info->type = IS_HTTPS;
            else if (is_http(buffer, n)) info->type = IS_HTTP;
        }
        pkt = info->type == IS_HTTP ? fake_http : fake_tls;
    }
    if (n <= 0 || pkt.size <= 0 || !pkt.data) {
        pkt.data = 0;
        return pkt;
    }

    /* p always has room for either source packet.  change_tls_sni is
     * transactional and never grows the source in this bounded API. */
    ssize_t ps = n > pkt.size ? n : pkt.size;
    char *p = alloc_pktd((size_t)ps);
    if (!p) {
        uniperror("malloc/mmap");
        pkt.data = 0;
        return pkt;
    }
    memset(p, 0, (size_t)ps);
    const char *sni = 0;
    if (opt->fake_sni_count > 0 && opt->fake_sni_list) {
        sni = opt->fake_sni_list[rand() % opt->fake_sni_count];
    }

    ssize_t f_size = opt->fake_tls_size;
    if (f_size < 0) {
        f_size = f_size < -n ? 0 : n + f_size;
    }
    if (f_size > n || f_size <= 0) {
        f_size = n;
    }

    bool use_orig = (opt->fake_mod & FM_ORIG) && info->type == IS_HTTPS;
    ssize_t source_size = use_orig ? n : pkt.size;
    if (source_size <= 0 || source_size > ps) {
        free_pktd(p, (size_t)ps);
        pkt.data = 0;
        return pkt;
    }
    if (use_orig) {
        memcpy(p, buffer, (size_t)n);
    }
    else {
        memcpy(p, pkt.data, (size_t)pkt.size);
    }
    ssize_t out_size = source_size;

    if (sni) {
        bool sni_changed = false;
        /* msize is a maximum, not a request to grow a static fake packet. */
        ssize_t target_size = f_size < source_size ? f_size : source_size;
        if (target_size <= 0) {
            target_size = source_size;
        }
        if (change_tls_sni(sni, p, source_size, target_size) == 0
                && source_size >= 5) {
            ssize_t record_size = (ssize_t)ANTOHS(p, 3) + 5;
            if (record_size >= 5 && record_size <= source_size) {
                /* The record header, not the allocation capacity, is the
                 * actual fake segment length after resizing/removal. */
                out_size = record_size;
                sni_changed = true;
            }
        }
        if (!sni_changed) {
            /* A failed transformation must not expose a partially resized
             * packet.  The public modifier is transactional; copy once more
             * to keep this fallback correct if its implementation changes. */
            if (use_orig) {
                memcpy(p, buffer, (size_t)n);
            }
            else {
                memcpy(p, pkt.data, (size_t)pkt.size);
            }
            out_size = source_size;
        }
    }

    if (opt->fake_mod & FM_RAND) {
        randomize_tls(p, out_size);
    }
    pkt.data = p;
    pkt.size = ps;
    pkt.alloc_size = ps;
    pkt.send_size = out_size;

    if (opt->fake_offset.m) {
        pkt.off = gen_offset(opt->fake_offset.pos,
            opt->fake_offset.flag, buffer, n, 0, info);
    }
    if (pkt.off > pkt.send_size || pkt.off < 0) {
        pkt.off = 0;
    }
    return pkt;
}


#ifdef __linux__
static int set_md5sig(int sfd, unsigned short key_len)
{
    struct tcp_md5sig md5 = {
        .tcpm_keylen = key_len
    };
    socklen_t addr_size = sizeof(md5.tcpm_addr);
    
    if (getpeername(sfd, 
            (struct sockaddr *)&md5.tcpm_addr, &addr_size) < 0) {
        uniperror("getpeername");
        return -1;
    }
    if (setsockopt(sfd, IPPROTO_TCP,
            TCP_MD5SIG, (char *)&md5, sizeof(md5)) < 0) {
        uniperror("setsockopt TCP_MD5SIG");
        return -1;
    }
    return 0;
}


static ssize_t send_fake(struct eval *val, const char *buffer,
        long pos, const struct desync_params *opt, struct packet pkt)
{
    int fds[2];
    if (pos <= 0) {
        return 0;
    }
    ssize_t available = pkt.send_size - pkt.off;
    if (available <= 0) {
        return send(val->fd, buffer, (size_t)pos, 0);
    }
    size_t fake_len = (size_t)pos;
    if ((ssize_t)fake_len > available) {
        fake_len = (size_t)available;
    }
    unsigned int unsent = 0;
    if (sock_unsent_bytes(val->fd, &unsent) < 0) {
        /* Without an observer we cannot safely keep a low TTL until the
         * fake leaves TCP.  Degrade to a normal original send. */
        LOG(LOG_S, "fake send queue observer unavailable; using original segment\n");
        return send(val->fd, buffer, (size_t)pos, 0);
    }
    if (unsent != 0) {
        /* Lowering TTL now would also affect earlier queued bytes. */
        return ERR_WAIT;
    }
    if (pipe(fds) < 0) {
        uniperror("pipe");
        return -1;
    }
    ssize_t ret = -1;

    val->restore_fake = 0;
    val->restore_fake_base = 0;
    val->restore_fake_len = 0;
    val->restore_orig = 0;
    val->restore_orig_len = 0;

    while (1) {
        char *p = pkt.data + pkt.off;
        val->restore_orig = buffer;

        if (setttl(val->fd, opt->ttl ? opt->ttl : DEFAULT_TTL) < 0) {
            break;
        }
        val->restore_ttl = 1;
        if (opt->md5sig && set_md5sig(val->fd, 5)) {
            break;
        }
        val->restore_md5 = opt->md5sig;

        struct iovec vec = { .iov_base = p, .iov_len = fake_len };

        ssize_t len = vmsplice(fds[1], &vec, 1, SPLICE_F_GIFT);
        if (len < 0) {
            int error = get_e();
            if (error == EINVAL) {
                /* Some kernels reject an unaligned GIFT iovec.  No page was
                 * queued in that case.  Restore TTL/MD5 before sending the
                 * original bytes; otherwise even an original segment could
                 * be dropped or authenticated with the fake socket options. */
                val->restore_orig_len = 0;
                LOG(LOG_S, "vmsplice GIFT unavailable; using original segment\n");
                if (restore_state(val) < 0) {
                    ret = -1;
                }
                else {
                    ret = send(val->fd, buffer, (size_t)pos, 0);
                }
            }
            else {
                errno = error;
                uniperror("vmsplice");
            }
            break;
        }
        len = splice(fds[0], 0, val->fd, 0, len, 0);
        if (len < 0) {
            uniperror("splice");
            break;
        }
        /* Register the mapping only after the kernel accepted the splice.
         * On every earlier error release_tcp_fake() can free it immediately. */
        val->restore_fake = p;
        val->restore_fake_base = pkt.data;
        val->restore_fake_len = (size_t)(pkt.alloc_size > 0
            ? pkt.alloc_size : pkt.size);
        /* Only bytes actually queued for the wire need to be restored for
         * retransmission; a short fake must not restore an unwritten tail. */
        val->restore_orig_len = (size_t)len;
        ret = len;
        break;
    }
    close(fds[0]);
    close(fds[1]);
    return ret;
}
#endif

#if defined(__APPLE__) && defined(FAKE_SUPPORT)

#include <netinet/ip.h>
#include <sys/ioctl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/bpf.h>
#ifndef DLT_NULL
#define DLT_NULL 0
#endif
#ifndef DLT_EN10MB
#define DLT_EN10MB 1
#endif
#ifndef DLT_RAW
#define DLT_RAW 12
#endif

// Fake-пакеты для macOS.
// Linux-версия использует vmsplice/splice (страницы перезаписываются, и
// ретрансмиссия несёт настоящие байты), Windows — TransmitFile. На macOS
// нет ни того, ни другого, поэтому fake подделывается через raw-сокет:
// сегмент с тем же seq и ЗАВЕДОМО НЕВЕРНОЙ контрольной суммой TCP — сервер
// его тихо отбрасывает, а DPI читает SNI из fake. Настоящие байты уходят
// обычным send(). Номера последовательностей (0.1.2): на macOS входящие
// TCP-пакеты НЕ доставляются raw-сокетам (tcp_input в XNU их не кормит) —
// поэтому приём идёт через BPF-снiffer (как tcpdump), а raw-сокет остаётся
// только для отправки fake. Снiffer открывается ДО connect
// (desync_raw_init): SYN-ACK и пакеты сервера кэшируются по соединениям
// и дают seq/ack fake. Fake работает только при запуске движка от root.

static int raw_fd = -1;

static uint16_t inet_cksum(const void *data, size_t len, uint32_t sum)
{
    const uint16_t *p = (const uint16_t *)data;
    for (; len > 1; len -= 2) sum += *p++;
    if (len) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static int raw_socket(void)
{
    if (raw_fd >= 0) return raw_fd;
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) {
        uniperror("socket RAW");
        return -1;
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        uniperror("IP_HDRINCL");
        close(fd);
        return -1;
    }
    // большой буфер приёма: raw-сокет видит весь TCP-трафик машины,
    // challenge-ACK не должен теряться под нагрузкой
    int rcvbuf = 1 << 18;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    fcntl(fd, F_SETFL, O_NONBLOCK);
    raw_fd = fd;
    return fd;
}

// --- BPF-снiffer (0.1.2) ---------------------------------------------------
// На macOS входящий TCP не доходит до raw-сокета — читаем его через BPF
// на всех не-loopback интерфейсах (по одному /dev/bpfN на интерфейс).
#define BPF_DEV_MAX 16
#define BPF_REQ_LEN (256 * 1024)      // запрошенный буфер (≤ BPF_MAXBUFSIZE)
static int bpf_fds[BPF_DEV_MAX];
static int bpf_dlts[BPF_DEV_MAX];
static char bpf_ifn[BPF_DEV_MAX][IFNAMSIZ];
static int bpf_n = 0;
/* XNU requires each read() to use exactly that descriptor's BIOCGBLEN
 * value.  Interfaces can have different buffer sizes, so keep a buffer per
 * descriptor instead of sharing the first interface's size. */
static char *bpf_rbuf[BPF_DEV_MAX];
static size_t bpf_rlen[BPF_DEV_MAX];
static time_t bpf_next_scan = 0;
// Счётчики для «снифер пуст» (0.1.3): пакеты вообще / ошибки L2 / IPv4 /
// TCP / совпадения с нашим соединением. Копятся с старта движка.
static unsigned sq_pkts, sq_rderr, sq_l2err, sq_ip4, sq_tcp, sq_mine;

// Разведка интерфейсов: вешаем BPF на ВСЕ не-loopback IPv4-интерфейсы
// (дедуп по имени). Повтор каждые 5 с — поймать интерфейс, поднявшийся
// позже старта (раньше хватало первого и одного-единственного).
static void bpf_scan(void)
{
    bpf_next_scan = time(NULL) + 5;
    struct ifaddrs *ifa = 0, *p;
    if (getifaddrs(&ifa) < 0) return;
    for (p = ifa; p; p = p->ifa_next) {
        if (bpf_n >= BPF_DEV_MAX) break;
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (p->ifa_flags & IFF_LOOPBACK) continue;
        int dup = 0;
        for (int i = 0; i < bpf_n; i++)
            if (strncmp(bpf_ifn[i], p->ifa_name, IFNAMSIZ) == 0) { dup = 1; break; }
        if (dup) continue;
        int fd = -1;
        for (int dev = 0; dev < BPF_DEV_MAX; dev++) {
            char path[40];
            snprintf(path, sizeof(path), "/dev/bpf%d", dev);
            fd = open(path, O_RDONLY | O_NONBLOCK);
            if (fd >= 0) break;
        }
        if (fd < 0) break;
        unsigned int blen = BPF_REQ_LEN;
        /* BIOCSBLEN may clamp or reject the request.  In either case query
         * the actual size: read() returns EINVAL for any other length.  If
         * setting it fails, the descriptor's default buffer is still usable. */
        (void)ioctl(fd, BIOCSBLEN, &blen);
        if (ioctl(fd, BIOCGBLEN, &blen) < 0 || blen == 0) {
            close(fd);
            continue;
        }
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, p->ifa_name, IFNAMSIZ - 1);
        if (ioctl(fd, BIOCSETIF, &ifr) < 0) { close(fd); continue; }
        unsigned int imm = 1;                  // пакеты сразу, не по порогу
        (void)ioctl(fd, BIOCIMMEDIATE, &imm);
        unsigned int see_sent = 1;             // исходящие SYN/ACK тоже нужны
#ifdef BIOCSSEESENT
        (void)ioctl(fd, BIOCSSEESENT, &see_sent);
#else
        (void)see_sent;
#endif
        unsigned int dlt = 0;
        if (ioctl(fd, BIOCGDLT, &dlt) < 0) dlt = 0;
        char *rbuf = malloc(blen);
        if (!rbuf) { close(fd); continue; }
        bpf_fds[bpf_n] = fd;
        bpf_dlts[bpf_n] = (int)dlt;
        bpf_rbuf[bpf_n] = rbuf;
        bpf_rlen[bpf_n] = blen;
        strncpy(bpf_ifn[bpf_n], p->ifa_name, IFNAMSIZ - 1);
        bpf_ifn[bpf_n][IFNAMSIZ - 1] = '\0';
        bpf_n++;
        LOG(LOG_E, "fake: sniffer: ifc=%s dlt=%u fd=%d buf=%u\n",
            bpf_ifn[bpf_n - 1], dlt, fd, blen);
    }
    freeifaddrs(ifa);
    if (bpf_n == 0)
        LOG(LOG_E, "fake: sniffer: нет IPv4-интерфейсов для захвата\n");
}

static void bpf_scan_due(void)
{
    if (time(NULL) >= bpf_next_scan) bpf_scan();
}

// Отброс накопленного ДО connect: свежий SYN-ACK не должен утонуть
// в мусоре чужого трафика, если буфер успел заполниться (0.1.3).
static void bpf_flush(void)
{
    for (int i = 0; i < bpf_n; i++) {
        if (!bpf_rbuf[i] || !bpf_rlen[i]) continue;
        while (read(bpf_fds[i], bpf_rbuf[i], bpf_rlen[i]) > 0) {}
    }
}

// Смещение IP внутри кадра по типу ссылки BPF.0 — ок.
static int bpf_l2_ip_off(int dlt, const char *pkt, unsigned int len,
        unsigned int *ip_off)
{
    switch (dlt) {
    case DLT_EN10MB: {
        if (len < 14) return -1;
        unsigned short etype;
        memcpy(&etype, pkt + 12, 2);
        etype = ntohs(etype);
        unsigned int off = 14;
        if (etype == 0x8100 || etype == 0x88A8) {   // VLAN
            if (len < 18) return -1;
            memcpy(&etype, pkt + 16, 2);
            etype = ntohs(etype);
            off = 18;
        }
        if (etype != 0x0800) return -1;
        *ip_off = off;
        return 0;
    }
    case DLT_NULL: {                                // loopback/utun: 4 байта AF
        if (len < 4) return -1;
        unsigned int fam;
        memcpy(&fam, pkt, 4);
        if (fam != (unsigned int)AF_INET && fam != htonl(AF_INET)) return -1;
        *ip_off = 4;
        return 0;
    }
    case DLT_RAW:
        *ip_off = 0;
        return 0;
    default:
        return -1;
    }
}

// Инициализация снifferа ДО connect (вызывается из proxy.c на каждой
// новой исходящей связи). Одна строка в лог — для диагностики.
void desync_raw_init(void)
{
    static int logged = 0;
    static int flushed = 0;
    if (geteuid() == 0) {
        if (raw_fd < 0) raw_socket();
        bpf_scan_due();
        /* Flush only the initial empty capture.  Flushing on every new
         * connection would discard SYN-ACK/data needed by other active
         * connections sharing the same BPF descriptors. */
        if (!flushed && bpf_n > 0) {
            bpf_flush();
            flushed = 1;
        }
    }
    if (!logged) {
        logged = 1;
        LOG(LOG_E, "fake: sniffer: raw_fd=%d bpf=%d euid=%d buf=%zu\n",
            raw_fd, bpf_n, (int)geteuid(), bpf_n ? bpf_rlen[0] : 0);
    }
}

struct raw_tuple {
    struct in_addr saddr, daddr;
    uint16_t sport, dport;
};

/* The engine normally uses an IPv6 socket with an IPv4-mapped destination
 * unless -X is supplied.  Raw fake sending itself is IPv4-only, but a mapped
 * connection still has a real IPv4 tuple and must not be rejected merely
 * because getsockname()/getpeername() report AF_INET6. */
static int raw_tuple_addr(const struct sockaddr *sa, socklen_t len,
        struct in_addr *addr, uint16_t *port)
{
    if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        *addr = a->sin_addr;
        *port = a->sin_port;
        return 0;
    }
    if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) {
            memcpy(addr, &a->sin6_addr.s6_addr[12], sizeof(*addr));
            *port = a->sin6_port;
            return 0;
        }
    }
    return -1;
}


static int get_raw_tuple(int fd, struct raw_tuple *t)
{
    struct sockaddr_storage a;
    socklen_t l = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &l) < 0
            || raw_tuple_addr((struct sockaddr *)&a, l,
                &t->saddr, &t->sport) < 0) return -1;
    l = sizeof(a);
    if (getpeername(fd, (struct sockaddr *)&a, &l) < 0
            || raw_tuple_addr((struct sockaddr *)&a, l,
                &t->daddr, &t->dport) < 0) return -1;
    return 0;
}

// Сегмент с явно заданными seq/ack в host byte order. Заголовки собираются
// побайтово (сетевой порядок на провод), чтобы не зависеть от раскладки
// struct tcphdr.
static int raw_send(const struct raw_tuple *t, uint32_t seq, uint32_t ack,
                    const char *payload, size_t plen, uint8_t ttl, int badsum)
{
    int fd = raw_socket();
    if (fd < 0) return -1;

    size_t tlen = 20 + plen;
    size_t total = 20 + tlen;
    char *buf = calloc(1, total);
    char *ps = calloc(1, 12 + tlen);
    if (!buf || !ps) { free(buf); free(ps); return -1; }

    // IP-заголовок. ВАЖНО (BSD/macOS raw-сокет): ip_len и ip_off ядро
    // принимает и проверяет в порядке байтов ХОСТА (см. raw_ip.c: сравнение
    // ip->ip_len с длиной пакета), на провод переводит само.
    buf[0] = 0x45;
    {
        uint16_t iplen = (uint16_t)total;
        memcpy(buf + 2, &iplen, 2);
        uint16_t ipoff = 0x4000;               // DF, host byte order
        memcpy(buf + 6, &ipoff, 2);
        buf[4] = 0x12; buf[5] = 0x34;          // ip_id ненулевой
    }
    buf[8] = (char)ttl;
    buf[9] = 6;                       // TCP
    memcpy(buf + 12, &t->saddr, 4);
    memcpy(buf + 16, &t->daddr, 4);
    // Контрольная сумма IP считается по СЕТЕВОМУ представлению заголовка
    {
        char ipnet[20];
        memcpy(ipnet, buf, 20);
        uint16_t nlen = htons((uint16_t)total);
        memcpy(ipnet + 2, &nlen, 2);
        uint16_t noff = htons(0x4000);
        memcpy(ipnet + 6, &noff, 2);
        uint16_t ipcs = inet_cksum(ipnet, 20, 0);
        memcpy(buf + 10, &ipcs, 2);
    }

    // TCP-заголовок
    char *th = buf + 20;
    memcpy(th + 0, &t->sport, 2);
    memcpy(th + 2, &t->dport, 2);
    uint32_t seqnet = htonl(seq);
    uint32_t acknet = htonl(ack);
    memcpy(th + 4, &seqnet, 4);
    memcpy(th + 8, &acknet, 4);
    th[12] = 0x50;                    // data offset = 5 слов
    th[13] = 0x18;                    // PSH+ACK
    uint16_t win = htons(65535);
    memcpy(th + 14, &win, 2);
    if (plen) memcpy(th + 20, payload, plen);

    // Контрольная сумма TCP (с псевдозаголовком)
    memcpy(ps + 0, &t->saddr, 4);
    memcpy(ps + 4, &t->daddr, 4);
    ps[9] = 6;
    uint16_t tl = htons((uint16_t)tlen);
    memcpy(ps + 10, &tl, 2);
    memcpy(ps + 12, th, tlen);
    uint16_t tc = inet_cksum(ps, 12 + tlen, 0);
    free(ps);
    if (badsum) tc = (uint16_t)~tc;   // сервер молча отбросит этот сегмент
    memcpy(th + 16, &tc, 2);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
#ifdef __APPLE__
    dst.sin_len = sizeof(dst);
#endif
    dst.sin_family = AF_INET;
    dst.sin_addr = t->daddr;
    ssize_t s = sendto(fd, buf, total, 0,
        (struct sockaddr *)&dst, sizeof(dst));
    if (s < 0) uniperror("sendto RAW");
    free(buf);
    return s == (ssize_t)total ? 0 : -1;
}

// --- 0.1.1: кэш seq/ack по соединениям -----------------------------------
// Пока соединение живёт, его seq/ack хранятся в слоте и обновляются по
// входящим пакетам сервера из очереди raw-сокета (монотонно вперёд).
// Так fake не зависит от challenge-ACK (ТСПУ может глотать probe) и не
// тормозит отправку ожиданием probe (до 500 мс на каждый fake).
struct seq_entry {
    uint32_t saddr, daddr;   // network order: локальный / сервер
    uint16_t sport, dport;
    uint32_t our_seq;        // host order: seq fake (= серверный ack)
    uint32_t our_ack;        // host order: ack fake (= наша rcv_nxt)
    uint8_t valid;
};
#define SEQ_CACHE_N 64
static struct seq_entry seq_cache[SEQ_CACHE_N];
static unsigned seq_cache_rr = 0;
// SYN-ACK, снятые из очереди при дренаже чужого для них fake-а:
// при первом fake соединения значения достаются отсюда, а не probe-ом.
#define SYN_RING_N 32
static struct seq_entry syn_ring[SYN_RING_N];
static unsigned syn_ring_rr = 0;

static struct seq_entry *seq_lookup(const struct raw_tuple *t)
{
    for (int i = 0; i < SEQ_CACHE_N; i++) {
        struct seq_entry *e = &seq_cache[i];
        if (e->saddr == t->saddr.s_addr && e->daddr == t->daddr.s_addr
                && e->sport == t->sport && e->dport == t->dport)
            return e;
    }
    return 0;
}

// Слот под соединение: найденный или новый (вытеснение — круговое).
static struct seq_entry *seq_slot(const struct raw_tuple *t)
{
    struct seq_entry *e = seq_lookup(t);
    if (e) return e;
    e = &seq_cache[seq_cache_rr++ % SEQ_CACHE_N];
    memset(e, 0, sizeof(*e));
    e->saddr = t->saddr.s_addr;
    e->daddr = t->daddr.s_addr;
    e->sport = t->sport;
    e->dport = t->dport;
    return e;
}

// Читает всю очередь raw-сокета (неблокирующе): пакеты сервера нашего
// соединения создают/обновляют запись *pe. Чужие потоки отбрасываются.
// Разбор одного IP-пакета (без L2): обновляет запись соединения или
// кольцо SYN-ACK. Общий для raw-сокета и BPF.
static void seq_handle_ip(const char *buf, ssize_t n,
        const struct raw_tuple *t, struct seq_entry **pe, int ip_len_network)
{
    if (n < 40) return;
    if ((buf[0] >> 4) != 4) return;              // не IPv4
    sq_ip4++;
    int ihl = (buf[0] & 0x0F) * 4;
    if (ihl < 20 || n < ihl + 20 || buf[9] != 6) return;  // не TCP
    sq_tcp++;
    const char *rth = buf + ihl;
    uint32_t saddr, daddr;
    uint16_t sport, dport;
    memcpy(&saddr, buf + 12, 4);
    memcpy(&daddr, buf + 16, 4);
    memcpy(&sport, rth + 0, 2);
    memcpy(&dport, rth + 2, 2);
    uint8_t flags = (uint8_t)rth[13];
    if (flags & 0x04) return;                    // RST
    int doff = ((rth[12] >> 4) & 0x0F) * 4;
    if (doff < 20 || n < ihl + doff) return;
    /* XNU converts ip_len to host order before delivering a raw-socket
     * packet, but a BPF frame still contains the wire-order field.  Use
     * ip_len for the payload size: an Ethernet capture can include padding,
     * and a short capture can omit the payload entirely. */
    uint16_t ip_len;
    memcpy(&ip_len, buf + 2, 2);
    if (ip_len_network) ip_len = ntohs(ip_len);
    if (ip_len < (uint16_t)(ihl + doff)) return;
    uint32_t seq, ack;
    memcpy(&seq, rth + 4, 4);
    memcpy(&ack, rth + 8, 4);
    /* TCP sequence/acknowledgement numbers are network byte order on wire.
     * Store them in host order: raw_send() serializes them again, and the
     * monotonic comparisons below must compare sequence values, not their
     * little-endian byte-reversed representations. */
    seq = ntohl(seq);
    ack = ntohl(ack);
    uint32_t payload = (uint32_t)(ip_len - ihl - doff);
    // Наша rcv_nxt: seq пакета (+1 за SYN/FIN) + данные.
    uint32_t rcv = seq;
    if (flags & 0x02) rcv++;
    if (flags & 0x01) rcv++;
    rcv += payload;

    int mine = (saddr == t->daddr.s_addr && daddr == t->saddr.s_addr
            && sport == t->dport && dport == t->sport);
    if (mine) sq_mine++;
    if (!mine) {
        // Чужой SYN-ACK — в кольцо (его fake ещё не дренировался).
        if ((flags & 0x12) == 0x12) {
            struct seq_entry *r = &syn_ring[syn_ring_rr++ % SYN_RING_N];
            memset(r, 0, sizeof(*r));
            r->saddr = daddr; r->daddr = saddr;
            r->sport = dport; r->dport = sport;
            r->our_seq = ack;
            r->our_ack = rcv;
            r->valid = 1;
        }
        return;
    }

    if (!*pe) *pe = seq_slot(t);
    struct seq_entry *e = *pe;
    if (!e->valid) {
        // Первый увиденный пакет — инициализация (SYN-ACK или данные).
        e->our_seq = ack;
        e->our_ack = rcv;
        e->valid = 1;
    } else {
        // Монотонно вперёд: повторы/переупорядоченные не откатывают.
        if ((int32_t)(ack - e->our_seq) > 0) e->our_seq = ack;
        if ((int32_t)(rcv - e->our_ack) > 0) e->our_ack = rcv;
    }
}

// Дренаж всех источников: raw-сокет (на macOS входящий TCP туда не идёт,
// оставлен на случай изменений ОС) + BPF-снiffer всех интерфейсов.
static void seq_drain(const struct raw_tuple *t, struct seq_entry **pe)
{
    if (raw_fd >= 0) {
        char buf[2048];
        for (;;) {
            ssize_t n = recv(raw_fd, buf, sizeof(buf), 0);
            if (n < 40) break;                   // EAGAIN / короткий
            seq_handle_ip(buf, n, t, pe, 0);
        }
    }
    bpf_scan_due();
    for (int i = 0; i < bpf_n; i++) {
        if (!bpf_rbuf[i] || !bpf_rlen[i]) continue;
        for (;;) {
            ssize_t n = read(bpf_fds[i], bpf_rbuf[i], bpf_rlen[i]);
            if (n < 0) {                         // EAGAIN — конец очереди
                if (errno != EAGAIN && errno != EWOULDBLOCK) sq_rderr++;
                break;
            }
            if (n == 0) break;
            ssize_t off = 0;
            while (off + (ssize_t)sizeof(struct bpf_hdr) <= n) {
                struct bpf_hdr h;
                memcpy(&h, bpf_rbuf[i] + off, sizeof(h));
                if (h.bh_hdrlen < sizeof(struct bpf_hdr)
                        || off + (ssize_t)h.bh_hdrlen > n)
                    break;
                const char *pkt = bpf_rbuf[i] + off + h.bh_hdrlen;
                if (off + (ssize_t)h.bh_hdrlen + (ssize_t)h.bh_caplen > n)
                    break;
                sq_pkts++;
                unsigned int ip_off = 0;
                if (bpf_l2_ip_off(bpf_dlts[i], pkt, h.bh_caplen, &ip_off) == 0
                        && h.bh_caplen > ip_off)
                    seq_handle_ip(pkt + ip_off, (ssize_t)h.bh_caplen - ip_off,
                        t, pe, 1);
                else
                    sq_l2err++;
                off += (ssize_t)BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
            }
        }
    }
}

static ssize_t send_fake(struct eval *val, const char *buffer,
        long pos, const struct desync_params *opt, struct packet pkt)
{
    struct raw_tuple t;
    uint32_t our_seq, our_ack;
    if (get_raw_tuple(val->fd, &t) < 0) {
        LOG(LOG_E, "fake: нет IPv4-соединения, fake пропущен\n");
    } else {
        struct seq_entry *e = 0;
        seq_drain(&t, &e);              // seq/ack из пакетов сервера
        if (!e || !e->valid) {
            // SYN-ACK, снятый дренажем другого fake-а, — уже в кольце.
            for (int i = 0; i < SYN_RING_N; i++) {
                struct seq_entry *r = &syn_ring[i];
                if (r->valid && r->saddr == t.saddr.s_addr
                        && r->daddr == t.daddr.s_addr
                        && r->sport == t.sport && r->dport == t.dport) {
                    e = seq_slot(&t);
                    e->our_seq = r->our_seq;
                    e->our_ack = r->our_ack;
                    e->valid = 1;
                    r->valid = 0;
                    break;
                }
            }
        }
        if (!e || !e->valid) {
            LOG(LOG_E, "fake: нет seq/ack (снифер: пакеты=%u rderr=%u "
                "l2err=%u ip4=%u tcp=%u свои=%u), fake пропущен\n",
                sq_pkts, sq_rderr, sq_l2err, sq_ip4, sq_tcp, sq_mine);
        } else {
        our_seq = e->our_seq;
        our_ack = e->our_ack;
        ssize_t flen = pkt.send_size - pkt.off;
        if (flen > pos) flen = pos;
        if (flen < 0) flen = 0;
        uint8_t ttl = opt->ttl ? (uint8_t)opt->ttl : DEFAULT_TTL;
        // fake: тот же seq, неверная контрольная сумма, TTL ограничен
        if (raw_send(&t, our_seq, our_ack,
                pkt.data + pkt.off, (size_t)flen, ttl, 1) == 0) {
            LOG(LOG_E, "fake: поддельный сегмент отправлен (%zd байт, ttl=%d)\n",
                flen, (int)ttl);
        } else {
            LOG(LOG_E, "fake: raw-сегмент не отправлен (нужен root?)\n");
        }
        }
    }
    // Настоящие байты — всегда обычным способом (fake им не мешает:
    // сервер отбрасывает сегмент с неверной суммой).
    return send(val->fd, buffer, pos, 0);
}

#endif

#ifdef _WIN32
#define MAX_TF 2

struct tf_s {
    HANDLE tfile;
    OVERLAPPED ov;
};

int tf_count = 0;
struct tf_s tf_exems[MAX_TF] = { 0 };


static struct tf_s *getTFE(void)
{
    struct tf_s *s = 0;
    if (tf_count < MAX_TF) 
        s = &tf_exems[tf_count];
    else {
        HANDLE events[MAX_TF];
        for (int i = 0; i < MAX_TF; i++) {
            events[i] = tf_exems[i].ov.hEvent;
        }
        DWORD ret = WaitForMultipleObjects(MAX_TF, events, FALSE, 0);
        
        if (ret >= WAIT_OBJECT_0 && ret < WAIT_OBJECT_0 + MAX_TF) {
            s = &tf_exems[ret - WAIT_OBJECT_0];
            CloseHandle(s->ov.hEvent);
            CloseHandle(s->tfile);
        }
    }
    if (s) memset(s, 0, sizeof(*s));
    return s;
}


static HANDLE openTempFile(void)
{
    char path[MAX_PATH], temp[MAX_PATH + 1];
    if (!GetTempPath(sizeof(temp), temp)) {
        uniperror("GetTempPath");
        return 0;
    }
    if (!GetTempFileName(temp, "t", 0, path)) {
        uniperror("GetTempFileName");
        return 0;
    }
    LOG(LOG_L, "temp file: %s\n", path);
    
    HANDLE hfile = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (hfile == INVALID_HANDLE_VALUE) {
        uniperror("CreateFileA");
        return 0;
    }
    return hfile;
}

    
static ssize_t send_fake(struct eval *val, const char *buffer,
        long pos, const struct desync_params *opt, struct packet pkt)
{
    struct tf_s *s = getTFE();
    if (!s) {
        return ERR_WAIT;
    }
    HANDLE hfile = openTempFile();
    if (!hfile) {
        return -1;
    }
    s->tfile = hfile;
    ssize_t len = -1, ps = pkt.send_size - pkt.off;
    
    while (1) {
        DWORD wrtcnt = 0;
        if (!WriteFile(hfile, pkt.data + pkt.off, ps < pos ? ps : pos, &wrtcnt, 0)) {
            uniperror("WriteFile");
            break;
        }
        if (ps < pos) {
            if (SetFilePointer(hfile, pos, 0, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
                uniperror("SetFilePointer");
                break;
            }
            if (!SetEndOfFile(hfile)) {
                uniperror("SetFileEnd");
                break;
            }
        }
        if (SetFilePointer(hfile, 0, 0, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
            uniperror("SetFilePointer");
            break;
        }
        if (setttl(val->fd, opt->ttl ? opt->ttl : DEFAULT_TTL) < 0) {
            break;
        }
        s->ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        if (!s->ov.hEvent) {
            uniperror("CreateEvent");
            break;
        }
        if (!TransmitFile(val->fd, s->tfile, pos, pos, &s->ov, 
                NULL, TF_USE_KERNEL_APC | TF_WRITE_BEHIND)) {
            if ((GetLastError() != ERROR_IO_PENDING) 
                        && (WSAGetLastError() != WSA_IO_PENDING)) {
                uniperror("TransmitFile");
                break;
            }
        }
        if (SetFilePointer(hfile, 0, 0, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
            uniperror("SetFilePointer");
            break;
        }
        if (!WriteFile(hfile, buffer, pos, &wrtcnt, 0)) {
            uniperror("WriteFile");
            break;
        }
        if (setttl(val->fd, params.def_ttl) < 0) {
            break;
        }
        len = pos;
        if (tf_count < MAX_TF) tf_count++;
        break;
    }
    if (len < 0) {
        CloseHandle(s->tfile);
        if (s->ov.hEvent) CloseHandle(s->ov.hEvent);
    }
    return len;
}
#endif

#ifdef __linux__
static void fake_transmission_hold(void)
{
    /* SIOCOUTQNSD==0 means TCP accepted the bytes, not that a qdisc or
     * driver has consumed them.  Keep the fake page and low TTL for the
     * same conservative hold used by current desync implementations. */
    struct timespec delay = { .tv_sec = 0, .tv_nsec = 20 * 1000 * 1000 };
    while (nanosleep(&delay, &delay) < 0 && errno == EINTR) {
    }
}
#endif


int restore_state(struct eval *val)
{
    int result = 0;
    #ifdef __linux__
    if (val->restore_fake && val->restore_orig_len > 0) {
        fake_transmission_hold();
    }
    if (val->restore_fake && val->restore_fake_base && val->restore_orig) {
        size_t fake_off = (size_t)(val->restore_fake
            - val->restore_fake_base);
        size_t restore_len = val->restore_orig_len;
        if (fake_off <= val->restore_fake_len) {
            size_t available = val->restore_fake_len - fake_off;
            if (restore_len > available) {
                restore_len = available;
            }
            memcpy(val->restore_fake, val->restore_orig, restore_len);
        }
    }
    if (val->restore_md5) {
        if (set_md5sig(val->fd, 0) < 0) {
            result = -1;
        }
        else {
            val->restore_md5 = 0;
        }
    }
    #endif
    #ifndef _WIN32
    /* Only the Linux sender registers a mapping.  Keep this fallback for
     * partially constructed error states without assuming pkt.data is the
     * page-aligned mmap base. */
    if (val->restore_fake_base) {
        if (munmap(val->restore_fake_base, val->restore_fake_len) < 0) {
            uniperror("munmap");
            result = -1;
        }
        else {
            val->restore_fake_base = 0;
        }
    }
    #endif
    val->restore_fake = 0;
    val->restore_orig = 0;
    val->restore_orig_len = 0;
    if (val->restore_ttl) {
        if (setttl(val->fd, params.def_ttl) < 0) {
            result = -1;
        }
        else {
            val->restore_ttl = 0;
        }
    }
    return result;
}


static ssize_t send_oob(int sfd, char *buffer,
        ssize_t n, long pos, const char *c)
{
    if (n <= pos) {
        return -1;
    }
    char rchar = buffer[pos];
    buffer[pos] = c[1] ? c[0] : 'a';
    
    ssize_t len = send(sfd, buffer, pos + 1, MSG_OOB);
    buffer[pos] = rchar;
    
    if (len < 0) {
        uniperror("send");
        return -1;
    }
    
    len--;
    if (len != pos) {
        return len;
    }
    return len;
}


static void init_proto_info(
        const char *buffer, size_t n, struct proto_info *info)
{
    if (!info->init) {
        char host[256];
        size_t host_pos = 0, host_end = 0, host_mid = 0;
        info->host_len = tls_client_hello_host(buffer, n,
            host, sizeof(host), &host_pos, &host_end, &host_mid);

        if (info->host_len) {
            info->type = IS_HTTPS;
            info->host_pos = (int)host_pos;
            info->host_end_pos = (int)host_end;
            info->host_mid_pos = (int)host_mid;
            memcpy(info->host, host, (size_t)info->host_len + 1);
        }
        else {
            char *http_host = 0;
            info->host_len = parse_http(buffer, n, &http_host, 0);
            if (info->host_len) {
                info->type = IS_HTTP;
                info->host_pos = (int)(http_host - buffer);
                info->host_end_pos = info->host_pos + info->host_len;
                info->host_mid_pos = info->host_pos + info->host_len / 2;
                if (info->host_len < (int)sizeof(info->host)) {
                    memcpy(info->host, http_host, (size_t)info->host_len);
                    info->host[info->host_len] = '\0';
                }
            }
        }
        info->init = 1;
    }
}


static long gen_offset(long pos, int flag,
        const char *buffer, size_t n, long lp, struct proto_info *info)
{
    if (flag & (OFFSET_SNI | OFFSET_HOST)) {
        init_proto_info(buffer, n, info);
        
        if (!info->host_pos 
                || ((flag & OFFSET_SNI) && info->type != IS_HTTPS)) {
            return -1;
        }

        int split = info->host_end_pos != info->host_pos + info->host_len;
        if (info->host_len <= 0) {
            return -1;
        }

        if (info->type == IS_HTTPS && split) {
            /* SNI can cross TLS record headers. Translate the host-relative
             * offset through the handshake map instead of adding it to the
             * first host byte. */
            long relative = pos;
            if (flag & OFFSET_END)
                relative += info->host_len;
            else if (flag & OFFSET_MID)
                relative += info->host_len / 2;
            else if (flag & OFFSET_RAND)
                relative += rand() % info->host_len;
            if (relative < 0 || relative > info->host_len) {
                return -1;
            }
            return tls_client_hello_host_at(buffer, n, (size_t)relative);
        }

        /* Keep the original offset semantics for a contiguous host. */
        pos += info->host_pos;
        if (flag & OFFSET_END)
            pos += info->host_len;
        else if (flag & OFFSET_MID)
            pos += info->host_len / 2;
        else if (flag & OFFSET_RAND)
            pos += rand() % info->host_len;
    }
    else if (flag & OFFSET_RAND) {
        pos += lp + (rand() % (n - lp));
    }
    else if (flag & OFFSET_MID) {
        pos += (n / 2);
    }
    else if (pos < 0 || (flag & OFFSET_END)) {
        pos += n;
    }
    return pos;
}


static void tamp(char *buffer, size_t bfsize, ssize_t *n, 
        const struct desync_params *dp, struct proto_info *info)
{
    if (dp->mod_http && is_http(buffer, *n)) {
        LOG(LOG_S, "modify HTTP: n=%zd\n", *n);
        if (mod_http(buffer, *n, dp->mod_http)) {
            LOG(LOG_E, "mod http error\n");
        }
    }
    if (dp->tlsminor_set && is_tls_chello(buffer, *n)) {
        ((uint8_t *)buffer)[2] = dp->tlsminor;
    }
    if (dp->tlsrec_n && is_tls_chello(buffer, *n)) {
        long lp = 0;
        struct part part;
        int i = 0, r = 0, rc = 0;
        /* Keep an immutable view for offset calculation.  part_tls()
         * inserts record headers and moves SNI; parsing the mutated buffer
         * with the original length makes host_at() fail on the next tlsrec
         * when SNI crosses a record boundary. */
        size_t original_n = (size_t)*n;
        char *offset_buffer = malloc(original_n);
        if (!offset_buffer) {
            LOG(LOG_E, "tlsrec: offset buffer allocation failed\n");
            return;
        }
        memcpy(offset_buffer, buffer, original_n);
        
        for (; r > 0 || i < dp->tlsrec_n; rc++, r--) {
            if (r <= 0) {
                part = dp->tlsrec[i];
                r = part.r; i++;
            }
            long pos = rc * 5;
            pos += gen_offset(part.pos, 
                part.flag, offset_buffer, original_n, lp, info);
                
            if (part.pos < 0 || part.flag) {
                pos -= 5;
            }
            pos += (long )part.s * (part.r - r);
            if (pos < lp) {
                LOG(LOG_E, "tlsrec cancel: %ld < %ld\n", pos, lp);
                break;
            }
            /* Only an actual five-byte insertion may advance the packet
             * length.  A rejected offset is a no-op, not a successful
             * transformation (important for an already fragmented CH). */
            if (part_tls(buffer + lp,
                    bfsize - lp, *n - lp, pos - lp) != 5) {
                LOG(LOG_E, "tlsrec error: pos=%ld, n=%zd\n", pos, *n);
                break;
            }
            LOG(LOG_S, "tlsrec: pos=%ld, n=%zd\n", pos, *n);
            *n += 5;
            lp = pos + 5;
        }
        free(offset_buffer);
    }
}


ssize_t desync(struct poolhd *pool, 
        struct eval *val, struct buffer *buff, ssize_t *np, bool *wait)
{
    struct desync_params dp = *val->pair->dp;
    struct proto_info info = { 0 };
    
    int sfd = val->fd;

    /* A previous fake/disorder part may have returned to the event loop
     * while its pages were still unsent.  Do not tamp or send the real tail
     * until that part has left TCP and restore_state() has run. */
    if (val->restore_fake || val->restore_ttl || val->restore_md5) {
        if (sock_has_notsent(sfd)) {
            set_timer(pool, val, params.await_int, TV_DELAY);
            *wait = true;
            return 0;
        }
        if (restore_state(val) < 0) {
            return -1;
        }
    }
    
    char *buffer = buff->data;
    size_t bfsize = buff->size;
    ssize_t offset = buff->offset;
    
    ssize_t skip = val->pair->round_sent;
    unsigned int part_skip = val->pair->part_sent;
    bool new_round = !val->pair->desync_started;
    val->pair->desync_started = true;

    if (new_round) {
        init_proto_info(buffer, *np, &info);
    }
    if (new_round && !skip && !offset && LOG_ENABLED) {
        if (info.host_pos) {
            if (info.host[0]) {
                LOG(LOG_S, "host: %s (%d)\n", info.host, info.host_pos);
            } else {
                LOG(LOG_S, "host: %.*s (%d)\n",
                    info.host_len, buffer + info.host_pos, info.host_pos);
            }
        } else {
            INIT_HEX_STR(buffer, (*np > 16 ? 16 : *np));
            LOG(LOG_S, "bytes: %s (%zd)\n", HEX_STR, *np);
        }
    }
    if (new_round && !skip && !offset) {
        tamp(buffer, bfsize, np, &dp, &info);
        /* TLS record insertion shifts SNI and can split it across records. */
        memset(&info, 0, sizeof(info));
        init_proto_info(buffer, *np, &info);
    }
    ssize_t n = *np;
    
    long lp = offset;
    struct part part;
    
    int i = 0, r = 0;
    unsigned int curr_part = 0;
    
    for (; r > 0 || i < dp.parts_n; r--) {
        if (r <= 0) {
            part = dp.parts[i];
            r = part.r; i++;
        }
        curr_part++;
        
        bool resume_fake = val->pair->fake_resume
            && val->pair->fake_resume_part == curr_part;
        long pos;
        if (resume_fake) {
            /* Do not recompute a clamped or random target after a short
             * send.  The saved absolute target belongs to this buffer. */
            pos = val->pair->fake_resume_pos;
        }
        else {
            pos = gen_offset(part.pos, part.flag, buffer, n, lp, &info);
            pos += (long )part.s * (part.r - r);
        }

        if (!resume_fake
                && (((skip && pos < skip)
                    || curr_part < part_skip) && !(part.flag & OFFSET_START))) {
            continue;
        }
        if (!resume_fake && offset && pos < offset) {
            continue;
        }
        if (pos < 0) {
            LOG(LOG_E, "split cancel: pos=%ld-%ld, n=%zd\n", lp, pos, n);
            break;
        }
        if (pos < lp) {
            if (resume_fake) {
                /* The saved fake target is already behind the consumed
                 * offset.  Finish that part without sending it again. */
                val->pair->fake_resume = 0;
                val->pair->part_sent = curr_part;
                continue;
            }
            LOG(LOG_E, "split cancel: pos=%ld-%ld, n=%zd\n", lp, pos, n);
            break;
        }
        if (pos > n) {
            LOG(LOG_E, "pos reduced: %ld -> %ld\n", pos, n);
            pos = n;
            if (resume_fake) {
                val->pair->fake_resume_pos = pos;
            }
        }
        ssize_t s = 0;

        if (resume_fake) {
            /* A previous fake attempt was short, failed with EAGAIN, or
             * waited in the socket queue.  Never generate another fake for
             * this part; the unsent bytes must be original on retransmission. */
            if (pos > lp) {
                s = send(sfd, buffer + lp, pos - lp, 0);
            }
        }
        else if (curr_part == part_skip) {
            if (pos > lp) {
                /* Compatibility fallback for a part resumed after its
                 * target was clamped before this state was recorded. */
                s = send(sfd, buffer + lp, pos - lp, 0);
            }
        }
        else
        {
        switch (part.m) {
            #ifdef FAKE_SUPPORT
            case DESYNC_FAKE:;
                struct packet pkt = get_tcp_fake(buffer, n, &info, &dp);
                if (!pkt.data) {
                    return -1;
                }
                /* Do not send a real tail before restore_state(): the
                 * spliced pages may still belong to the kernel.  Shorten this
                 * fake part to the transformed record and let the normal
                 * loop send the remaining original bytes after restoration. */
                ssize_t fake_available = pkt.send_size - pkt.off;
                if (fake_available <= 0) {
                    pos = lp;
                } else if (pos - lp > fake_available) {
                    pos = lp + (long)fake_available;
                }
                if (pos != lp) {
                    /* Save the clamped target before send_fake().  If the
                     * send is short, the next callback uses original bytes
                     * up to this exact target rather than a new fake. */
                    val->pair->fake_resume = 1;
                    val->pair->fake_resume_part = curr_part;
                    val->pair->fake_resume_pos = pos;
                    s = send_fake(val, buffer + lp, pos - lp, &dp, pkt);
                }
                release_tcp_fake(val, pkt);
                break;
            #endif
            case DESYNC_OOB:
                s = send_oob(sfd,
                    buffer + lp, bfsize - lp, pos - lp, dp.oob_char);
                break;

            case DESYNC_DISORDER:
            case DESYNC_DISOOB:
                if (!((part.r - r) % 2)
                        && setttl(sfd, 1) < 0) {
                    s = -1;
                    break;
                }
                val->restore_ttl = 1;

                if (part.m == DESYNC_DISOOB)
                    s = send_oob(sfd,
                        buffer + lp, bfsize - lp, pos - lp, dp.oob_char);
                else
                    s = send(sfd, buffer + lp, pos - lp, 0);

                if (s < 0) {
                    uniperror("send");
                }
                break;

            case DESYNC_SPLIT:
            case DESYNC_NONE:
            default:
                s = send(sfd, buffer + lp, pos - lp, 0);
                break;
        }
        LOG(LOG_S, "split: pos=%ld-%ld (%zd), m: %s\n", lp, pos, s, demode_str[part.m]);
        }
        if (s == ERR_WAIT) {
            /* No part was consumed.  Keep part_sent at the previous part.
             * For a fake, fake_resume also makes the retry use original
             * bytes if the fake could not be queued. */
            set_timer(pool, val, params.await_int, TV_DELAY);
            *wait = true;
            return lp - offset;
        }
        if (s < 0) {
            if (get_e() == EAGAIN || get_e() == EWOULDBLOCK) {
                if (val->pair->fake_resume && val->pair->fake_resume_part == curr_part) {
                    set_timer(pool, val, params.await_int, TV_DELAY);
                    *wait = true;
                }
                return lp - offset;
            }
            /* A terminal send error closes this connection.  Restore before
             * del_event() returns its input buffers to the pool. */
            (void)restore_state(val);
            val->pair->fake_resume = 0;
            return -1;
        }
        bool short_send = s != (pos - lp);
        if (short_send) {
            /* The bytes accepted by send/splice are consumed, but the part
             * itself is not complete.  Do not advance part_sent: the next
             * call resumes at buffer+offset and sends the remaining prefix. */
            bool fake_pending = val->pair->fake_resume
                && val->pair->fake_resume_part == curr_part;
            bool restore_pending = val->restore_fake || val->restore_ttl
                || val->restore_md5;
            if (restore_pending && sock_has_notsent(sfd)) {
                set_timer(pool, val, params.await_int, TV_DELAY);
                *wait = true;
                return lp + s - offset;
            }
            if (restore_state(val) < 0) {
                val->pair->fake_resume = 0;
                return -1;
            }
            if (fake_pending || (s == 0 && pos > lp)) {
                /* A zero-length splice or a saved fake resume must not spin
                 * in a writable event loop. */
                set_timer(pool, val, params.await_int, TV_DELAY);
                *wait = true;
            }
            LOG(LOG_E, "%zd != %ld\n", s, pos - lp);
            return lp + s - offset;
        }

        /* Only a completely sent part may be skipped on the next callback. */
        bool fake_part_done = val->pair->fake_resume
            && val->pair->fake_resume_part == curr_part;
        val->pair->part_sent = curr_part;
        bool restore_pending = val->restore_fake || val->restore_ttl
            || val->restore_md5;
        if ((restore_pending && sock_has_notsent(sfd))
                || (params.wait_send
                    && curr_part > part_skip)) {
            LOG(LOG_S, "sock_has_notsent\n");
            set_timer(pool, val, params.await_int, TV_DELAY);
            *wait = true;
            return pos - offset;
        }
        if (restore_state(val) < 0) {
            val->pair->fake_resume = 0;
            return -1;
        }
        if (fake_part_done) {
            val->pair->fake_resume = 0;
        }
        lp = pos;
    }
    if (val->pair->fake_resume) {
        /* Never send the tail while an active fake part still owns socket
         * options or a page reference. */
        set_timer(pool, val, params.await_int, TV_DELAY);
        *wait = true;
        return lp - offset;
    }
    // send all/rest
    if (lp < n) {
        LOG((lp ? LOG_S : LOG_L), "send: pos=%ld-%zd\n", lp, n);
        ssize_t sent = send(sfd, buffer + lp, n - lp, 0);
        if (sent < 0) {
            if (get_e() == EAGAIN || get_e() == EWOULDBLOCK) {
                return lp - offset;
            }
            uniperror("send");
            return -1;
        }
        /* A nonblocking TCP socket may accept only a prefix.  Report the
         * actual consumed bytes so on_tunnel() retains the unsent tail. */
        if (sent != n - lp) {
            return lp + sent - offset;
        }
    }
    return n - offset;
}


int pre_desync(int sfd, struct desync_params *dp)
{
    #ifdef __linux__
    if (dp->drop_sack && drop_sack(sfd)) {
        return -1;
    }
    #endif
    return 0;
}

int post_desync(int sfd, struct desync_params *dp)
{
    #ifdef __linux__
    int nop = 0;
    if (dp->drop_sack) {
        if (setsockopt(sfd, SOL_SOCKET, 
                SO_DETACH_FILTER, &nop, sizeof(nop)) == -1) {
            uniperror("setsockopt SO_DETACH_FILTER");
            return -1;
        }
    }
    #endif
    return 0;
}


ssize_t desync_udp(int sfd, char *buffer, 
        ssize_t n, const struct sockaddr *dst, struct desync_params *dp)
{
    if (LOG_ENABLED) {
        INIT_HEX_STR(buffer, (n > 16 ? 16 : n));
        LOG(LOG_S, "bytes: %s (%zd)\n", HEX_STR, n);
    }
    if (dp->udp_fake_count != 0) {
        struct packet pkt;
        if (dp->fake_data.data) {
            pkt = dp->fake_data;
        }
        else {
            pkt = fake_udp;
        }
        if (dp->fake_offset.m) {
            if (pkt.size > dp->fake_offset.pos) { 
                pkt.size -= dp->fake_offset.pos;
                pkt.data += dp->fake_offset.pos;
            }
            else pkt.size = 0;
        }
        int bttl = dp->ttl ? dp->ttl : DEFAULT_TTL;
        if (setttl(sfd, bttl) < 0) {
            return -1;
        }
        for (int i = 0; i < dp->udp_fake_count; i++) {
            ssize_t len = send(sfd, pkt.data, pkt.size, 0);
            if (len < 0) {
                uniperror("send");
                return -1;
            }
        }
        if (setttl(sfd, params.def_ttl) < 0) {
            return -1;
        }
    }
    return send(sfd, buffer, n, 0);
}
