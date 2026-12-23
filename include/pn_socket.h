#ifndef POORIA_NET_SOCKET_H
#define POORIA_NET_SOCKET_H

#include "pn_types.h"
#include "pn_time.h"
#include <sys/socket.h>
#include <netinet/in.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  PN_FAMILY_ANY  = 0,
  PN_FAMILY_IPV4 = 4,
  PN_FAMILY_IPV6 = 6
} pn_family_t;

typedef struct {
  struct sockaddr_storage ss;
  socklen_t len;
  int family; /* AF_INET or AF_INET6 */
  uint16_t port;
  char ip[INET6_ADDRSTRLEN];
} pn_addr_t;

typedef struct {
  pn_addr_t *addrs;
  size_t count;
  uint64_t elapsed_us;
  char canonical[PN_MAX_HOST_LEN + 1];
} pn_dns_result_t;

typedef struct {
  int fd;
  int family;
  int socktype; /* SOCK_STREAM or SOCK_DGRAM */
  bool nonblocking;
} pn_sock_t;

#define PN_INVALID_SOCK ((pn_sock_t){ -1, AF_UNSPEC, 0, false })

/* Address utilities */
pn_status_t pn_addr_parse(const char *ip, uint16_t port, pn_addr_t *out, pn_error_t *err);
pn_status_t pn_addr_from_sockaddr(const struct sockaddr *sa, socklen_t len, pn_addr_t *out);
pn_status_t pn_addr_format(const pn_addr_t *addr, char *buf, size_t bufsz);
bool pn_addr_is_loopback(const pn_addr_t *addr);
bool pn_addr_is_private(const pn_addr_t *addr);
bool pn_addr_is_multicast(const pn_addr_t *addr);
bool pn_addr_is_ip_literal(const char *host);

/* DNS resolution (IPv4 + IPv6) */
pn_status_t pn_dns_resolve(const char *host, uint16_t port, pn_family_t family,
                           int socktype, pn_dns_result_t *out, pn_error_t *err);
void pn_dns_result_free(pn_dns_result_t *res);
pn_status_t pn_dns_reverse(const pn_addr_t *addr, char *host, size_t host_sz, pn_error_t *err);

/* Socket helpers */
bool pn_sock_valid(const pn_sock_t *s);
void pn_sock_close(pn_sock_t *s);
pn_status_t pn_sock_set_nonblocking(pn_sock_t *s, bool nonblocking, pn_error_t *err);
pn_status_t pn_sock_set_nodelay(pn_sock_t *s, bool nodelay, pn_error_t *err);
pn_status_t pn_sock_set_reuseaddr(pn_sock_t *s, bool enable, pn_error_t *err);
pn_status_t pn_sock_set_buffers(pn_sock_t *s, int rcvbuf, int sndbuf, pn_error_t *err);
pn_status_t pn_sock_local_addr(const pn_sock_t *s, pn_addr_t *out, pn_error_t *err);
pn_status_t pn_sock_peer_addr(const pn_sock_t *s, pn_addr_t *out, pn_error_t *err);

/* Readiness wait using poll() (no FD_SETSIZE limit). */
#define PN_POLL_READ  0x01
#define PN_POLL_WRITE 0x02
#define PN_POLL_ERR   0x04

pn_status_t pn_sock_wait(int fd, int events, int32_t timeout_ms,
                         const pn_cancel_t *cancel, int *out_revents, pn_error_t *err);

/* TCP sockets (IPv4, IPv6, and dual-stack when host is NULL or "::"). */
pn_status_t pn_tcp_listen(const char *host, uint16_t port, int backlog,
                          pn_family_t family, bool dual_stack,
                          pn_sock_t *out, pn_error_t *err);
pn_status_t pn_tcp_accept(const pn_sock_t *server, int32_t timeout_ms,
                          const pn_cancel_t *cancel,
                          pn_sock_t *out_client, pn_addr_t *out_peer, pn_error_t *err);
pn_status_t pn_tcp_connect(const char *host, uint16_t port, pn_family_t family,
                           int32_t timeout_ms, const pn_cancel_t *cancel,
                           pn_sock_t *out, pn_addr_t *out_peer,
                           uint64_t *out_dns_us, uint64_t *out_connect_us,
                           pn_error_t *err);
pn_status_t pn_tcp_send_all(const pn_sock_t *s, const uint8_t *data, size_t len,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            size_t *out_sent, pn_error_t *err);
pn_status_t pn_tcp_recv_some(const pn_sock_t *s, uint8_t *buf, size_t max_len,
                             int32_t timeout_ms, const pn_cancel_t *cancel,
                             size_t *out_n, pn_error_t *err);
pn_status_t pn_tcp_recv_exact(const pn_sock_t *s, uint8_t *buf, size_t len,
                              int32_t timeout_ms, const pn_cancel_t *cancel,
                              pn_error_t *err);

/* UDP sockets (IPv4, IPv6, broadcast, multicast for LAN discovery). */
pn_status_t pn_udp_bind(const char *host, uint16_t port, pn_family_t family,
                        bool reuse_port, pn_sock_t *out, pn_error_t *err);
pn_status_t pn_udp_open(pn_family_t family, pn_sock_t *out, pn_error_t *err);
pn_status_t pn_udp_set_broadcast(const pn_sock_t *s, bool enable, pn_error_t *err);
pn_status_t pn_udp_join_multicast(const pn_sock_t *s, const char *group_ip,
                                  pn_error_t *err);
pn_status_t pn_udp_set_multicast_loop(const pn_sock_t *s, bool enable, pn_error_t *err);
pn_status_t pn_udp_set_multicast_ttl(const pn_sock_t *s, int ttl, pn_error_t *err);
pn_status_t pn_udp_sendto(const pn_sock_t *s, const pn_addr_t *dest,
                          const uint8_t *data, size_t len, pn_error_t *err);
pn_status_t pn_udp_recvfrom(const pn_sock_t *s, uint8_t *buf, size_t max_len,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            size_t *out_len, pn_addr_t *out_src, pn_error_t *err);

/* Wake pipe helper for interrupting poll() across threads. */
pn_status_t pn_wake_pair(int fds[2], pn_error_t *err);
void pn_wake_signal(int write_fd);
void pn_wake_drain(int read_fd);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_SOCKET_H */
