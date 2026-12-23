#include "pn_socket.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
  int one = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
  (void)fd;
#endif
}

static int fam_to_af(pn_family_t f) {
  if (f == PN_FAMILY_IPV4) return AF_INET;
  if (f == PN_FAMILY_IPV6) return AF_INET6;
  return AF_UNSPEC;
}

pn_status_t pn_addr_from_sockaddr(const struct sockaddr *sa, socklen_t len, pn_addr_t *out) {
  if (!sa || !out || len == 0 || len > (socklen_t)sizeof(out->ss)) return PN_ERR_INVALID_ARG;
  memset(out, 0, sizeof(*out));
  memcpy(&out->ss, sa, (size_t)len);
  out->len = len;
  out->family = sa->sa_family;
  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
    out->port = ntohs(s4->sin_port);
    if (!inet_ntop(AF_INET, &s4->sin_addr, out->ip, sizeof(out->ip))) return PN_ERR_INVALID_ARG;
    return PN_OK;
  }
  if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
    out->port = ntohs(s6->sin6_port);
    if (!inet_ntop(AF_INET6, &s6->sin6_addr, out->ip, sizeof(out->ip))) return PN_ERR_INVALID_ARG;
    return PN_OK;
  }
  return PN_ERR_UNSUPPORTED;
}

pn_status_t pn_addr_parse(const char *ip, uint16_t port, pn_addr_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!ip || !*ip || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "empty IP address");
  memset(out, 0, sizeof(*out));

  struct sockaddr_in s4;
  memset(&s4, 0, sizeof(s4));
  if (inet_pton(AF_INET, ip, &s4.sin_addr) == 1) {
    s4.sin_family = AF_INET;
    s4.sin_port = htons(port);
    return pn_addr_from_sockaddr((const struct sockaddr *)&s4, sizeof(s4), out);
  }
  struct sockaddr_in6 s6;
  memset(&s6, 0, sizeof(s6));
  if (inet_pton(AF_INET6, ip, &s6.sin6_addr) == 1) {
    s6.sin6_family = AF_INET6;
    s6.sin6_port = htons(port);
    return pn_addr_from_sockaddr((const struct sockaddr *)&s6, sizeof(s6), out);
  }
  return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid IP literal '%s'", ip);
}

bool pn_addr_is_ip_literal(const char *host) {
  if (!host || !*host) return false;
  struct in_addr a4;
  struct in6_addr a6;
  return inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1;
}

pn_status_t pn_addr_format(const pn_addr_t *addr, char *buf, size_t bufsz) {
  if (!addr || !buf || bufsz == 0) return PN_ERR_INVALID_ARG;
  int n;
  if (addr->family == AF_INET6) {
    n = snprintf(buf, bufsz, "[%s]:%u", addr->ip, (unsigned)addr->port);
  } else {
    n = snprintf(buf, bufsz, "%s:%u", addr->ip, (unsigned)addr->port);
  }
  return (n > 0 && (size_t)n < bufsz) ? PN_OK : PN_ERR_LIMIT_EXCEEDED;
}

bool pn_addr_is_loopback(const pn_addr_t *addr) {
  if (!addr) return false;
  if (addr->family == AF_INET) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)&addr->ss;
    return (ntohl(s4->sin_addr.s_addr) >> 24) == 127U;
  }
  if (addr->family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&addr->ss;
    return IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr);
  }
  return false;
}

bool pn_addr_is_private(const pn_addr_t *addr) {
  if (!addr) return false;
  if (pn_addr_is_loopback(addr)) return true;
  if (addr->family == AF_INET) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)&addr->ss;
    uint32_t ip = ntohl(s4->sin_addr.s_addr);
    if ((ip >> 24) == 10U) return true;
    if ((ip >> 20) == 0xAC1U) return true; /* 172.16.0.0/12 */
    if ((ip >> 16) == 0xC0A8U) return true; /* 192.168.0.0/16 */
    if ((ip >> 16) == 0xA9FEU) return true; /* 169.254.0.0/16 */
    return false;
  }
  if (addr->family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&addr->ss;
    if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) return true;
    if ((s6->sin6_addr.s6_addr[0] & 0xFEu) == 0xFCu) return true; /* fc00::/7 */
  }
  return false;
}

bool pn_addr_is_multicast(const pn_addr_t *addr) {
  if (!addr) return false;
  if (addr->family == AF_INET) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)&addr->ss;
    uint32_t ip = ntohl(s4->sin_addr.s_addr);
    return (ip >> 28) == 0x0Eu; /* 224.0.0.0/4 */
  }
  if (addr->family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&addr->ss;
    return IN6_IS_ADDR_MULTICAST(&s6->sin6_addr);
  }
  return false;
}

pn_status_t pn_dns_resolve(const char *host, uint16_t port, pn_family_t family,
                           int socktype, pn_dns_result_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!host || !*host || !out) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid DNS arguments");
  }
  if (strlen(host) > PN_MAX_HOST_LEN) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "hostname exceeds %d chars", PN_MAX_HOST_LEN);
  }
  memset(out, 0, sizeof(*out));
  char portbuf[16];
  snprintf(portbuf, sizeof(portbuf), "%u", (unsigned)port);

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = fam_to_af(family);
  hints.ai_socktype = socktype;
  hints.ai_flags = AI_CANONNAME;

  uint64_t t0 = pn_now_monotonic_us();
  struct addrinfo *res = NULL;
  int rc = getaddrinfo(host, portbuf, &hints, &res);
  out->elapsed_us = pn_now_monotonic_us() - t0;
  if (rc != 0) {
    return pn_err_set(err, PN_ERR_DNS, "DNS lookup failed for '%s': %s", host, gai_strerror(rc));
  }

  size_t count = 0;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6) count++;
  }
  if (count == 0) {
    freeaddrinfo(res);
    return pn_err_set(err, PN_ERR_DNS, "no IPv4/IPv6 addresses for '%s'", host);
  }
  out->addrs = (pn_addr_t *)calloc(count, sizeof(pn_addr_t));
  if (!out->addrs) {
    freeaddrinfo(res);
    return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  }
  size_t idx = 0;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6) {
      if (pn_addr_from_sockaddr(ai->ai_addr, ai->ai_addrlen, &out->addrs[idx]) == PN_OK) {
        if (idx == 0 && ai->ai_canonname) {
          pn_strlcpy(out->canonical, ai->ai_canonname, sizeof(out->canonical));
        }
        idx++;
      }
    }
  }
  out->count = idx;
  freeaddrinfo(res);
  return PN_OK;
}

void pn_dns_result_free(pn_dns_result_t *res) {
  if (!res) return;
  free(res->addrs);
  memset(res, 0, sizeof(*res));
}

pn_status_t pn_dns_reverse(const pn_addr_t *addr, char *host, size_t host_sz, pn_error_t *err) {
  pn_err_clear(err);
  if (!addr || !host || host_sz == 0) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid argument");
  int rc = getnameinfo((const struct sockaddr *)&addr->ss, addr->len,
                       host, (socklen_t)host_sz, NULL, 0, NI_NAMEREQD);
  if (rc != 0) {
    rc = getnameinfo((const struct sockaddr *)&addr->ss, addr->len,
                     host, (socklen_t)host_sz, NULL, 0, NI_NUMERICHOST);
  }
  if (rc != 0) return pn_err_set(err, PN_ERR_DNS, "reverse DNS failed: %s", gai_strerror(rc));
  return PN_OK;
}

bool pn_sock_valid(const pn_sock_t *s) {
  if (!s || s->fd < 0) return false;
  struct stat st;
  return fstat(s->fd, &st) == 0 && S_ISSOCK(st.st_mode);
}

void pn_sock_close(pn_sock_t *s) {
  if (!s || s->fd < 0) return;
  close(s->fd);
  s->fd = -1;
}

pn_status_t pn_sock_set_nonblocking(pn_sock_t *s, bool nonblocking, pn_error_t *err) {
  if (!pn_sock_valid(s)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  int fl = fcntl(s->fd, F_GETFL, 0);
  if (fl < 0) return pn_err_set(err, PN_ERR_IO, "fcntl(F_GETFL): %s", strerror(errno));
  int nfl = nonblocking ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
  if (fcntl(s->fd, F_SETFL, nfl) < 0) {
    return pn_err_set(err, PN_ERR_IO, "fcntl(F_SETFL): %s", strerror(errno));
  }
  s->nonblocking = nonblocking;
  return PN_OK;
}

pn_status_t pn_sock_set_nodelay(pn_sock_t *s, bool nodelay, pn_error_t *err) {
  if (!pn_sock_valid(s)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  int val = nodelay ? 1 : 0;
  if (setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, &val, sizeof(val)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "setsockopt(TCP_NODELAY): %s", strerror(errno));
  }
  return PN_OK;
}

pn_status_t pn_sock_set_reuseaddr(pn_sock_t *s, bool enable, pn_error_t *err) {
  if (!pn_sock_valid(s)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  int val = enable ? 1 : 0;
  if (setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "setsockopt(SO_REUSEADDR): %s", strerror(errno));
  }
  return PN_OK;
}

pn_status_t pn_sock_set_buffers(pn_sock_t *s, int rcvbuf, int sndbuf, pn_error_t *err) {
  if (!pn_sock_valid(s)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  if (rcvbuf > 0 && setsockopt(s->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "setsockopt(SO_RCVBUF): %s", strerror(errno));
  }
  if (sndbuf > 0 && setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "setsockopt(SO_SNDBUF): %s", strerror(errno));
  }
  return PN_OK;
}

pn_status_t pn_sock_local_addr(const pn_sock_t *s, pn_addr_t *out, pn_error_t *err) {
  if (!pn_sock_valid(s) || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  struct sockaddr_storage ss;
  socklen_t slen = sizeof(ss);
  if (getsockname(s->fd, (struct sockaddr *)&ss, &slen) != 0) {
    return pn_err_set(err, PN_ERR_IO, "getsockname: %s", strerror(errno));
  }
  return pn_addr_from_sockaddr((const struct sockaddr *)&ss, slen, out);
}

pn_status_t pn_sock_peer_addr(const pn_sock_t *s, pn_addr_t *out, pn_error_t *err) {
  if (!pn_sock_valid(s) || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  struct sockaddr_storage ss;
  socklen_t slen = sizeof(ss);
  if (getpeername(s->fd, (struct sockaddr *)&ss, &slen) != 0) {
    return pn_err_set(err, PN_ERR_IO, "getpeername: %s", strerror(errno));
  }
  return pn_addr_from_sockaddr((const struct sockaddr *)&ss, slen, out);
}

pn_status_t pn_sock_wait(int fd, int events, int32_t timeout_ms,
                         const pn_cancel_t *cancel, int *out_revents, pn_error_t *err) {
  pn_err_clear(err);
  if (fd < 0) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid fd");
  if (pn_cancel_is_set(cancel)) return pn_err_set(err, PN_ERR_CANCELLED, "operation cancelled");

  uint64_t deadline = pn_deadline_after(timeout_ms);
  int wake_fd = cancel ? atomic_load(&cancel->wake_fd) : -1;

  for (;;) {
    int32_t wait_ms = pn_deadline_remaining_ms(deadline);
    if (deadline != 0 && wait_ms == 0) {
      return pn_err_set(err, PN_ERR_TIMEOUT, "socket wait timed out");
    }
    /* Cap wait slice so cancellation works even without a wake_fd attached. */
    if (cancel && wake_fd < 0 && (wait_ms < 0 || wait_ms > 50)) {
      wait_ms = 50;
    }

    struct pollfd pfds[2];
    nfds_t nfds = 1;
    pfds[0].fd = fd;
    pfds[0].events = 0;
    pfds[0].revents = 0;
    if (events & PN_POLL_READ) pfds[0].events |= POLLIN;
    if (events & PN_POLL_WRITE) pfds[0].events |= POLLOUT;

    if (wake_fd >= 0) {
      pfds[1].fd = wake_fd;
      pfds[1].events = POLLIN;
      pfds[1].revents = 0;
      nfds = 2;
    }

    int r = poll(pfds, nfds, wait_ms);
    if (r < 0) {
      if (errno == EINTR) {
        if (pn_cancel_is_set(cancel)) return pn_err_set(err, PN_ERR_CANCELLED, "operation cancelled");
        continue;
      }
      return pn_err_set(err, PN_ERR_IO, "poll: %s", strerror(errno));
    }
    if (pn_cancel_is_set(cancel)) {
      return pn_err_set(err, PN_ERR_CANCELLED, "operation cancelled");
    }
    if (r == 0) {
      if (deadline != 0 && pn_deadline_expired(deadline)) {
        return pn_err_set(err, PN_ERR_TIMEOUT, "socket wait timed out");
      }
      continue;
    }
    if (nfds == 2 && (pfds[1].revents & POLLIN)) {
      return pn_err_set(err, PN_ERR_CANCELLED, "operation cancelled");
    }
    if (pfds[0].revents != 0) {
      int rev = 0;
      if (pfds[0].revents & (POLLIN | POLLHUP)) rev |= PN_POLL_READ;
      if (pfds[0].revents & POLLOUT) rev |= PN_POLL_WRITE;
      if (pfds[0].revents & (POLLERR | POLLNVAL)) rev |= PN_POLL_ERR;
      if (out_revents) *out_revents = rev;
      return PN_OK;
    }
  }
}

pn_status_t pn_tcp_listen(const char *host, uint16_t port, int backlog,
                          pn_family_t family, bool dual_stack,
                          pn_sock_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null output socket");
  *out = PN_INVALID_SOCK;
  if (backlog <= 0) backlog = 128;

  char portbuf[16];
  snprintf(portbuf, sizeof(portbuf), "%u", (unsigned)port);

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = dual_stack ? AF_INET6 : fam_to_af(family);
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;

  const char *bind_host = (host && *host) ? host : NULL;
  struct addrinfo *res = NULL;
  int gai = getaddrinfo(bind_host, portbuf, &hints, &res);
  if (gai != 0) {
    return pn_err_set(err, PN_ERR_DNS, "cannot resolve listen addr '%s': %s",
                      bind_host ? bind_host : "*", gai_strerror(gai));
  }

  int chosen = -1;
  int chosen_fam = AF_UNSPEC;
  int last_errno = 0;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) { last_errno = errno; continue; }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (ai->ai_family == AF_INET6) {
      int v6only = dual_stack ? 0 : 1;
      (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }
    set_nosigpipe(fd);
    if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, backlog) == 0) {
      chosen = fd;
      chosen_fam = ai->ai_family;
      break;
    }
    last_errno = errno;
    close(fd);
  }
  freeaddrinfo(res);
  if (chosen < 0) {
    return pn_err_set(err, PN_ERR_IO, "listen failed on port %u: %s",
                      (unsigned)port, strerror(last_errno ? last_errno : EADDRNOTAVAIL));
  }
  out->fd = chosen;
  out->family = chosen_fam;
  out->socktype = SOCK_STREAM;
  out->nonblocking = false;
  return PN_OK;
}

pn_status_t pn_tcp_accept(const pn_sock_t *server, int32_t timeout_ms,
                          const pn_cancel_t *cancel,
                          pn_sock_t *out_client, pn_addr_t *out_peer, pn_error_t *err) {
  pn_err_clear(err);
  if (!pn_sock_valid(server) || !out_client) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid server socket");
  }
  *out_client = PN_INVALID_SOCK;
  int rev = 0;
  pn_status_t st = pn_sock_wait(server->fd, PN_POLL_READ, timeout_ms, cancel, &rev, err);
  if (st != PN_OK) return st;

  struct sockaddr_storage ss;
  socklen_t slen = sizeof(ss);
  int cfd;
  for (;;) {
    cfd = accept(server->fd, (struct sockaddr *)&ss, &slen);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return PN_ERR_WOULDBLOCK;
      return pn_err_set(err, PN_ERR_IO, "accept: %s", strerror(errno));
    }
    break;
  }
  set_nosigpipe(cfd);
  out_client->fd = cfd;
  out_client->family = ss.ss_family;
  out_client->socktype = SOCK_STREAM;
  out_client->nonblocking = false;
  if (out_peer) pn_addr_from_sockaddr((const struct sockaddr *)&ss, slen, out_peer);
  return PN_OK;
}

pn_status_t pn_tcp_connect(const char *host, uint16_t port, pn_family_t family,
                           int32_t timeout_ms, const pn_cancel_t *cancel,
                           pn_sock_t *out, pn_addr_t *out_peer,
                           uint64_t *out_dns_us, uint64_t *out_connect_us,
                           pn_error_t *err) {
  pn_err_clear(err);
  if (!host || !*host || !out || port == 0) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid connect arguments");
  }
  *out = PN_INVALID_SOCK;

  pn_dns_result_t dns;
  pn_status_t st = pn_dns_resolve(host, port, family, SOCK_STREAM, &dns, err);
  if (out_dns_us) *out_dns_us = dns.elapsed_us;
  if (st != PN_OK) return st;

  uint64_t t_conn = pn_now_monotonic_us();
  uint64_t deadline = pn_deadline_after(timeout_ms > 0 ? timeout_ms : PN_DEFAULT_TIMEOUT_MS);
  pn_status_t last_st = PN_ERR_CONNECT;

  for (size_t i = 0; i < dns.count; i++) {
    if (pn_cancel_is_set(cancel)) {
      pn_dns_result_free(&dns);
      return pn_err_set(err, PN_ERR_CANCELLED, "connect cancelled");
    }
    pn_addr_t *a = &dns.addrs[i];
    int fd = socket(a->family, SOCK_STREAM, 0);
    if (fd < 0) continue;
    set_nosigpipe(fd);
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    int cr = connect(fd, (const struct sockaddr *)&a->ss, a->len);
    if (cr != 0) {
      if (errno != EINPROGRESS && errno != EWOULDBLOCK) {
        pn_err_set(err, PN_ERR_CONNECT, "connect to %s:%u failed: %s", a->ip, port, strerror(errno));
        close(fd);
        continue;
      }
      int32_t rem = pn_deadline_remaining_ms(deadline);
      int rev = 0;
      pn_status_t wst = pn_sock_wait(fd, PN_POLL_WRITE, rem, cancel, &rev, err);
      if (wst != PN_OK) {
        last_st = wst;
        close(fd);
        if (wst == PN_ERR_CANCELLED) break;
        continue;
      }
      int soerr = 0;
      socklen_t slen = sizeof(soerr);
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
        pn_err_set(err, PN_ERR_CONNECT, "connect to %s:%u failed: %s", a->ip, port, strerror(soerr));
        close(fd);
        continue;
      }
    }
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl);
    out->fd = fd;
    out->family = a->family;
    out->socktype = SOCK_STREAM;
    out->nonblocking = false;
    if (out_peer) *out_peer = *a;
    if (out_connect_us) *out_connect_us = pn_now_monotonic_us() - t_conn;
    pn_dns_result_free(&dns);
    pn_err_clear(err);
    return PN_OK;
  }

  if (out_connect_us) *out_connect_us = pn_now_monotonic_us() - t_conn;
  pn_dns_result_free(&dns);
  if (err && err->code == PN_OK) {
    pn_err_set(err, last_st, "unable to connect to %s:%u", host, (unsigned)port);
  }
  return last_st;
}

pn_status_t pn_tcp_send_all(const pn_sock_t *s, const uint8_t *data, size_t len,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            size_t *out_sent, pn_error_t *err) {
  pn_err_clear(err);
  if (out_sent) *out_sent = 0;
  if (!pn_sock_valid(s) || (len > 0 && !data)) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid send argument");
  }
  uint64_t deadline = pn_deadline_after(timeout_ms);
  size_t done = 0;
  while (done < len) {
    if (pn_cancel_is_set(cancel)) return pn_err_set(err, PN_ERR_CANCELLED, "send cancelled");
    int32_t rem = pn_deadline_remaining_ms(deadline);
    int rev = 0;
    pn_status_t wst = pn_sock_wait(s->fd, PN_POLL_WRITE, rem, cancel, &rev, err);
    if (wst != PN_OK) return wst;

    ssize_t n = send(s->fd, data + done, len - done, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
      if (errno == EPIPE || errno == ECONNRESET) {
        return pn_err_set(err, PN_ERR_CLOSED, "peer closed connection");
      }
      return pn_err_set(err, PN_ERR_IO, "send: %s", strerror(errno));
    }
    if (n == 0) return pn_err_set(err, PN_ERR_CLOSED, "send returned 0");
    done += (size_t)n;
    if (out_sent) *out_sent = done;
  }
  return PN_OK;
}

pn_status_t pn_tcp_recv_some(const pn_sock_t *s, uint8_t *buf, size_t max_len,
                             int32_t timeout_ms, const pn_cancel_t *cancel,
                             size_t *out_n, pn_error_t *err) {
  pn_err_clear(err);
  if (out_n) *out_n = 0;
  if (!pn_sock_valid(s) || !buf || max_len == 0) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid recv argument");
  }
  int rev = 0;
  pn_status_t wst = pn_sock_wait(s->fd, PN_POLL_READ, timeout_ms, cancel, &rev, err);
  if (wst != PN_OK) return wst;

  for (;;) {
    ssize_t n = recv(s->fd, buf, max_len, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return PN_ERR_WOULDBLOCK;
      if (errno == ECONNRESET) return pn_err_set(err, PN_ERR_CLOSED, "connection reset");
      return pn_err_set(err, PN_ERR_IO, "recv: %s", strerror(errno));
    }
    if (out_n) *out_n = (size_t)n;
    return PN_OK; /* n == 0 means clean EOF */
  }
}

pn_status_t pn_tcp_recv_exact(const pn_sock_t *s, uint8_t *buf, size_t len,
                              int32_t timeout_ms, const pn_cancel_t *cancel,
                              pn_error_t *err) {
  uint64_t deadline = pn_deadline_after(timeout_ms);
  size_t done = 0;
  while (done < len) {
    int32_t rem = pn_deadline_remaining_ms(deadline);
    size_t got = 0;
    pn_status_t st = pn_tcp_recv_some(s, buf + done, len - done, rem, cancel, &got, err);
    if (st == PN_ERR_WOULDBLOCK) continue;
    if (st != PN_OK) return st;
    if (got == 0) return pn_err_set(err, PN_ERR_CLOSED, "unexpected EOF");
    done += got;
  }
  return PN_OK;
}

/* --- UDP --- */
pn_status_t pn_udp_open(pn_family_t family, pn_sock_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null output socket");
  int af = (family == PN_FAMILY_IPV6) ? AF_INET6 : AF_INET;
  int fd = socket(af, SOCK_DGRAM, 0);
  if (fd < 0) return pn_err_set(err, PN_ERR_IO, "socket(SOCK_DGRAM): %s", strerror(errno));
  out->fd = fd;
  out->family = af;
  out->socktype = SOCK_DGRAM;
  out->nonblocking = false;
  return PN_OK;
}

pn_status_t pn_udp_bind(const char *host, uint16_t port, pn_family_t family,
                        bool reuse_port, pn_sock_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null output socket");
  *out = PN_INVALID_SOCK;

  char portbuf[16];
  snprintf(portbuf, sizeof(portbuf), "%u", (unsigned)port);
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = (family == PN_FAMILY_ANY) ? AF_INET : fam_to_af(family);
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_flags = AI_PASSIVE;

  struct addrinfo *res = NULL;
  int gai = getaddrinfo((host && *host) ? host : NULL, portbuf, &hints, &res);
  if (gai != 0) return pn_err_set(err, PN_ERR_DNS, "UDP resolve failed: %s", gai_strerror(gai));

  int chosen = -1;
  int chosen_fam = AF_UNSPEC;
  int last_errno = 0;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) { last_errno = errno; continue; }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuse_port) (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#else
    (void)reuse_port;
#endif
    if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
      chosen = fd;
      chosen_fam = ai->ai_family;
      break;
    }
    last_errno = errno;
    close(fd);
  }
  freeaddrinfo(res);
  if (chosen < 0) {
    return pn_err_set(err, PN_ERR_IO, "UDP bind failed on port %u: %s",
                      (unsigned)port, strerror(last_errno));
  }
  out->fd = chosen;
  out->family = chosen_fam;
  out->socktype = SOCK_DGRAM;
  out->nonblocking = false;
  return PN_OK;
}

pn_status_t pn_udp_set_broadcast(const pn_sock_t *s, bool enable, pn_error_t *err) {
  if (!pn_sock_valid(s)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  int val = enable ? 1 : 0;
  if (setsockopt(s->fd, SOL_SOCKET, SO_BROADCAST, &val, sizeof(val)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "SO_BROADCAST: %s", strerror(errno));
  }
  return PN_OK;
}

pn_status_t pn_udp_join_multicast(const pn_sock_t *s, const char *group_ip, pn_error_t *err) {
  if (!pn_sock_valid(s) || !group_ip) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid multicast args");
  if (s->family == AF_INET) {
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    if (inet_pton(AF_INET, group_ip, &mreq.imr_multiaddr) != 1) {
      return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid IPv4 multicast group '%s'", group_ip);
    }
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(s->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0) {
      return pn_err_set(err, PN_ERR_IO, "IP_ADD_MEMBERSHIP: %s", strerror(errno));
    }
    return PN_OK;
  }
  if (s->family == AF_INET6) {
    struct ipv6_mreq mreq6;
    memset(&mreq6, 0, sizeof(mreq6));
    if (inet_pton(AF_INET6, group_ip, &mreq6.ipv6mr_multiaddr) != 1) {
      return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid IPv6 multicast group '%s'", group_ip);
    }
    mreq6.ipv6mr_interface = 0;
    if (setsockopt(s->fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq6, sizeof(mreq6)) != 0) {
      return pn_err_set(err, PN_ERR_IO, "IPV6_JOIN_GROUP: %s", strerror(errno));
    }
    return PN_OK;
  }
  return pn_err_set(err, PN_ERR_UNSUPPORTED, "unsupported socket family");
}

pn_status_t pn_udp_set_multicast_loop(const pn_sock_t *s, bool enable, pn_error_t *err) {
  if (!pn_sock_valid(s)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid socket");
  if (s->family == AF_INET) {
    unsigned char loop = enable ? 1 : 0;
    if (setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) != 0) {
      return pn_err_set(err, PN_ERR_IO, "IP_MULTICAST_LOOP: %s", strerror(errno));
    }
    return PN_OK;
  }
  int loop6 = enable ? 1 : 0;
  if (setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop6, sizeof(loop6)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "IPV6_MULTICAST_LOOP: %s", strerror(errno));
  }
  return PN_OK;
}

pn_status_t pn_udp_set_multicast_ttl(const pn_sock_t *s, int ttl, pn_error_t *err) {
  if (!pn_sock_valid(s) || ttl < 0 || ttl > 255) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid multicast TTL");
  }
  if (s->family == AF_INET) {
    unsigned char v = (unsigned char)ttl;
    if (setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_TTL, &v, sizeof(v)) != 0) {
      return pn_err_set(err, PN_ERR_IO, "IP_MULTICAST_TTL: %s", strerror(errno));
    }
    return PN_OK;
  }
  if (setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &ttl, sizeof(ttl)) != 0) {
    return pn_err_set(err, PN_ERR_IO, "IPV6_MULTICAST_HOPS: %s", strerror(errno));
  }
  return PN_OK;
}

pn_status_t pn_udp_sendto(const pn_sock_t *s, const pn_addr_t *dest,
                          const uint8_t *data, size_t len, pn_error_t *err) {
  pn_err_clear(err);
  if (!pn_sock_valid(s) || !dest || (len > 0 && !data)) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid UDP sendto args");
  }
  if (len > 65507U) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "UDP payload too large");
  ssize_t n = sendto(s->fd, data, len, MSG_NOSIGNAL,
                     (const struct sockaddr *)&dest->ss, dest->len);
  if (n < 0) return pn_err_set(err, PN_ERR_IO, "sendto: %s", strerror(errno));
  return PN_OK;
}

pn_status_t pn_udp_recvfrom(const pn_sock_t *s, uint8_t *buf, size_t max_len,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            size_t *out_len, pn_addr_t *out_src, pn_error_t *err) {
  pn_err_clear(err);
  if (out_len) *out_len = 0;
  if (!pn_sock_valid(s) || !buf || max_len == 0) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid UDP recvfrom args");
  }
  int rev = 0;
  pn_status_t wst = pn_sock_wait(s->fd, PN_POLL_READ, timeout_ms, cancel, &rev, err);
  if (wst != PN_OK) return wst;

  struct sockaddr_storage ss;
  socklen_t slen = sizeof(ss);
  ssize_t n = recvfrom(s->fd, buf, max_len, 0, (struct sockaddr *)&ss, &slen);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return PN_ERR_WOULDBLOCK;
    return pn_err_set(err, PN_ERR_IO, "recvfrom: %s", strerror(errno));
  }
  if (out_len) *out_len = (size_t)n;
  if (out_src) pn_addr_from_sockaddr((const struct sockaddr *)&ss, slen, out_src);
  return PN_OK;
}

pn_status_t pn_wake_pair(int fds[2], pn_error_t *err) {
  if (pipe(fds) != 0) return pn_err_set(err, PN_ERR_IO, "pipe: %s", strerror(errno));
  for (int i = 0; i < 2; i++) {
    int fl = fcntl(fds[i], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fds[i], F_SETFL, fl | O_NONBLOCK);
    (void)fcntl(fds[i], F_SETFD, FD_CLOEXEC);
  }
  return PN_OK;
}

void pn_wake_signal(int write_fd) {
  if (write_fd < 0) return;
  uint8_t b = 1;
  ssize_t r = write(write_fd, &b, 1);
  (void)r;
}

void pn_wake_drain(int read_fd) {
  if (read_fd < 0) return;
  uint8_t tmp[64];
  while (read(read_fd, tmp, sizeof(tmp)) > 0) {}
}
