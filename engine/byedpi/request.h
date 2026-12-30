#ifndef REQUEST_H
#define REQUEST_H

#include <stddef.h>

/* Результат предварительного разбора первого запроса клиента. */
#define REQUEST_WAIT 0
#define REQUEST_READY 1
#define REQUEST_UNKNOWN 2

/*
 * TLS ClientHello может быть разделён и по TCP, и между TLS-record.
 * Возвращает 1 для полного ClientHello, 0 для неполного и -1 для
 * нераспознанного/повреждённого начала потока.
 */
int tls_client_hello_status(const char *buffer, size_t size);

/*
 * Извлекает SNI из ClientHello, в том числе из нескольких TLS-record.
 * Позиции задаются в исходном TCP-потоке (не в сжатом handshake-буфере).
 * host_pos/host_end_pos/host_mid_pos могут быть NULL.
 */
int tls_client_hello_host(const char *buffer, size_t size,
        char *host, size_t host_cap,
        size_t *host_pos, size_t *host_end_pos, size_t *host_mid_pos);

/* Позиция host_index-го байта SNI; host_index == len даёт конец SNI.
 * -1 означает ошибку или позицию за пределами SNI. */
int tls_client_hello_host_at(const char *buffer, size_t size, size_t host_index);

/* Нужно ли дождаться полного HTTP/TLS-заголовка перед подключением. */
int client_request_status(const char *buffer, size_t size);

#endif
