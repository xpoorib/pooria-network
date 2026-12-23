#ifndef POORIA_NET_POOL_H
#define POORIA_NET_POOL_H

#include "pn_types.h"
#include "pn_socket.h"
#include "pn_tls.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Thread-safe TCP/TLS connection pool keyed by (scheme, host, port). */
typedef struct {
  char key[PN_MAX_HOST_LEN + 32];
  pn_sock_t sock;
  pn_tls_conn_t *tls; /* NULL for plaintext */
  uint64_t created_ms;
  uint64_t last_used_ms;
  uint32_t reuse_count;
  bool in_use;
} pn_pooled_conn_t;

typedef struct {
  pthread_mutex_t mu;
  pn_pooled_conn_t *slots;
  size_t cap;
  size_t max_per_host;
  uint32_t idle_ttl_ms;
  uint32_t max_reuse;
  uint64_t hits;
  uint64_t misses;
  uint64_t evictions;
} pn_pool_t;

pn_status_t pn_pool_init(pn_pool_t *p, size_t max_total, size_t max_per_host,
                         uint32_t idle_ttl_ms, uint32_t max_reuse);
void pn_pool_destroy(pn_pool_t *p);

/* Acquire a healthy idle connection or NULL (caller opens new connection). */
pn_pooled_conn_t *pn_pool_acquire(pn_pool_t *p, const char *scheme,
                                  const char *host, uint16_t port);

/* Return a healthy connection to the pool (pool takes ownership of sock/tls). */
pn_status_t pn_pool_release(pn_pool_t *p, const char *scheme,
                            const char *host, uint16_t port,
                            pn_pooled_conn_t *existing,
                            pn_sock_t sock, pn_tls_conn_t *tls, bool reusable);

/* Discard an acquired connection (closes sock/tls). */
void pn_pool_discard(pn_pool_t *p, pn_pooled_conn_t *conn);

/* Close expired idle connections. Returns number evicted. */
size_t pn_pool_evict_expired(pn_pool_t *p);

size_t pn_pool_idle_count(pn_pool_t *p);
void pn_pool_stats(pn_pool_t *p, uint64_t *hits, uint64_t *misses, uint64_t *evictions);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_POOL_H */
