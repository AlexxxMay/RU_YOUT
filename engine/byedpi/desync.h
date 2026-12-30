#ifndef DESYNC_H
#define DESYNC_H

#define STR_MODE

#include <stdint.h>
#include <stddef.h>

#include "conev.h"
#include "params.h"

#ifdef _WIN32
    #include <winsock2.h>
#else
    #include <sys/socket.h>
#endif

ssize_t desync(struct poolhd *pool, struct eval *val, struct buffer *buff, ssize_t *n, bool *wait);

ssize_t desync_udp(int sfd, char *buffer, ssize_t n, const struct sockaddr *dst, struct desync_params *dp);

int setttl(int fd, int ttl);

int pre_desync(int sfd, struct desync_params *dp);

int post_desync(int sfd, struct desync_params *dp);

/* Restore queued fake bytes and socket options before a buffer is reused
 * or its connection is closed. Returns -1 if an option/page could not be
 * restored; callers must not continue sending on that connection. */
int restore_state(struct eval *val);

struct proto_info {
    char init, type;
    int host_len, host_pos;
    int host_end_pos, host_mid_pos;
    /* Parsed host, not necessarily contiguous in a multi-record TLS stream. */
    char host[256];
};

static long gen_offset(long pos, int flag,
        const char *buffer, size_t n, long lp, struct proto_info *info);
#endif
