#include "pn_pool.h"
#include "pn_time.h"

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void make_key(char *out, size_t sz, const char *scheme, const char *host, uint16_t port) {
  snprintf(out, sz, "%s://%s:%u", scheme ? scheme : "http", host ? host : "", (unsigned)port);
}

static bool conn_is_alive(const pn_pooled_conn_t *c) {
  if (!pn_sock_valid(&c->sock)) return false;
  struct pollfd pfd = { c->sock.fd, POLLIN, 0 };
  int r = poll(&pfd, 1, 0);
  if (r < 0) return false;
  if (r == 0) return true; /* idle, no EOF/error pending */
  /* Readable on an idle pooled HTTP socket means EOF or unexpected data/RST. */
  return false;
}

static void close_slot(pn_pooled_conn_t *c) {
  if (c->tls) {
    pn_tls_close(c->tls);
    c->tls = NULL;
  }
  if (c->sock.fd >= 0) {
    pn_sock_close(&c->sock);
  }
  c->key[0] = '\0';
  c->in_use = false;
  c->reuse_count = 0;
}

pn_status_t pn_pool_init(pn_pool_t *p, size_t max_total, size_t max_per_host,
                         uint32_t idle_ttl_ms, uint32_t max_reuse) {
  if (!p || max_total == 0) return PN_ERR_INVALID_ARG;
  memset(p, 0, sizeof(*p));
  pthread_mutex_init(&p->mu, NULL);
  p->cap = max_total;
  p->max_per_host = max_per_host > 0 ? max_per_host : max_total;
  p->idle_ttl_ms = idle_ttl_ms > 0 ? idle_ttl_ms : 30000U;
  p->max_reuse = max_reuse > 0 ? max_reuse : 100U;
  p->slots = (pn_pooled_conn_t *)calloc(p->cap, sizeof(*p->slots));
  if (!p->slots) return PN_ERR_NOMEM;
  for (size_t i = 0; i < p->cap; i++) p->slots[i].sock = PN_INVALID_SOCK;
  return PN_OK;
}

void pn_pool_destroy(pn_pool_t *p) {
  if (!p) return;
  pthread_mutex_lock(&p->mu);
  for (size_t i = 0; i < p->cap; i++) {
    close_slot(&p->slots[i]);
  }
  free(p->slots);
  p->slots = NULL;
  p->cap = 0;
  pthread_mutex_unlock(&p->mu);
  pthread_mutex_destroy(&p->mu);
}

pn_pooled_conn_t *pn_pool_acquire(pn_pool_t *p, const char *scheme,
                                  const char *host, uint16_t port) {
  if (!p || !host) return NULL;
  char key[PN_MAX_HOST_LEN + 32];
  make_key(key, sizeof(key), scheme, host, port);
  uint64_t now = pn_now_monotonic_ms();

  pthread_mutex_lock(&p->mu);
  for (size_t i = 0; i < p->cap; i++) {
    pn_pooled_conn_t *c = &p->slots[i];
    if (c->in_use || c->sock.fd < 0) continue;
    if (strcmp(c->key, key) != 0) continue;
    if (now - c->last_used_ms > p->idle_ttl_ms || c->reuse_count >= p->max_reuse || !conn_is_alive(c)) {
      close_slot(c);
      p->evictions++;
      continue;
    }
    c->in_use = true;
    c->reuse_count++;
    c->last_used_ms = now;
    p->hits++;
    pthread_mutex_unlock(&p->mu);
    return c;
  }
  p->misses++;
  pthread_mutex_unlock(&p->mu);
  return NULL;
}

pn_status_t pn_pool_release(pn_pool_t *p, const char *scheme,
                            const char *host, uint16_t port,
                            pn_pooled_conn_t *existing,
                            pn_sock_t sock, pn_tls_conn_t *tls, bool reusable) {
  if (!p) {
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return PN_ERR_INVALID_ARG;
  }
  uint64_t now = pn_now_monotonic_ms();
  pthread_mutex_lock(&p->mu);

  if (existing) {
    if (reusable && existing->reuse_count < p->max_reuse && pn_sock_valid(&existing->sock)) {
      existing->last_used_ms = now;
      existing->in_use = false;
      pthread_mutex_unlock(&p->mu);
      return PN_OK;
    }
    close_slot(existing);
    pthread_mutex_unlock(&p->mu);
    return PN_OK;
  }

  if (!reusable || !pn_sock_valid(&sock)) {
    pthread_mutex_unlock(&p->mu);
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return PN_OK;
  }

  char key[PN_MAX_HOST_LEN + 32];
  make_key(key, sizeof(key), scheme, host, port);
  size_t host_count = 0;
  pn_pooled_conn_t *empty = NULL;
  pn_pooled_conn_t *oldest_idle = NULL;

  for (size_t i = 0; i < p->cap; i++) {
    pn_pooled_conn_t *c = &p->slots[i];
    if (c->sock.fd < 0 && !c->in_use) {
      if (!empty) empty = c;
      continue;
    }
    if (strcmp(c->key, key) == 0) host_count++;
    if (!c->in_use && (!oldest_idle || c->last_used_ms < oldest_idle->last_used_ms)) {
      oldest_idle = c;
    }
  }

  if (host_count >= p->max_per_host) {
    pthread_mutex_unlock(&p->mu);
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return PN_ERR_FULL;
  }

  pn_pooled_conn_t *target = empty;
  if (!target && oldest_idle) {
    close_slot(oldest_idle);
    p->evictions++;
    target = oldest_idle;
  }
  if (!target) {
    pthread_mutex_unlock(&p->mu);
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return PN_ERR_FULL;
  }

  pn_strlcpy(target->key, key, sizeof(target->key));
  target->sock = sock;
  target->tls = tls;
  target->created_ms = now;
  target->last_used_ms = now;
  target->reuse_count = 0;
  target->in_use = false;
  pthread_mutex_unlock(&p->mu);
  return PN_OK;
}

void pn_pool_discard(pn_pool_t *p, pn_pooled_conn_t *conn) {
  if (!p || !conn) return;
  pthread_mutex_lock(&p->mu);
  close_slot(conn);
  pthread_mutex_unlock(&p->mu);
}

size_t pn_pool_evict_expired(pn_pool_t *p) {
  if (!p) return 0;
  uint64_t now = pn_now_monotonic_ms();
  size_t n = 0;
  pthread_mutex_lock(&p->mu);
  for (size_t i = 0; i < p->cap; i++) {
    pn_pooled_conn_t *c = &p->slots[i];
    if (!c->in_use && c->sock.fd >= 0 && (now - c->last_used_ms > p->idle_ttl_ms)) {
      close_slot(c);
      p->evictions++;
      n++;
    }
  }
  pthread_mutex_unlock(&p->mu);
  return n;
}

size_t pn_pool_idle_count(pn_pool_t *p) {
  if (!p) return 0;
  size_t n = 0;
  pthread_mutex_lock(&p->mu);
  for (size_t i = 0; i < p->cap; i++) {
    if (!p->slots[i].in_use && p->slots[i].sock.fd >= 0) n++;
  }
  pthread_mutex_unlock(&p->mu);
  return n;
}

void pn_pool_stats(pn_pool_t *p, uint64_t *hits, uint64_t *misses, uint64_t *evictions) {
  if (!p) return;
  pthread_mutex_lock(&p->mu);
  if (hits) *hits = p->hits;
  if (misses) *misses = p->misses;
  if (evictions) *evictions = p->evictions;
  pthread_mutex_unlock(&p->mu);
}
