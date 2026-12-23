#ifndef POORIA_NET_RATELIMIT_H
#define POORIA_NET_RATELIMIT_H

#include "pn_types.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Thread-safe token bucket limiter (burst + steady refill rate). */
typedef struct {
  pthread_mutex_t mu;
  double capacity;
  double tokens;
  double refill_per_sec;
  uint64_t last_us;
} pn_token_bucket_t;

void pn_bucket_init(pn_token_bucket_t *b, double rate_per_sec, double burst);
void pn_bucket_destroy(pn_token_bucket_t *b);
bool pn_bucket_allow(pn_token_bucket_t *b, double cost);
double pn_bucket_available(pn_token_bucket_t *b);

/* Per-key rate limiter + sliding window counter with LRU-style eviction. */
typedef struct pn_ratelimit_entry pn_ratelimit_entry_t;

typedef struct {
  pthread_mutex_t mu;
  uint32_t max_requests;
  uint32_t window_ms;
  size_t max_keys;
  pn_ratelimit_entry_t *entries;
  size_t entry_count;
  size_t entry_cap;
  uint64_t total_allowed;
  uint64_t total_denied;
} pn_rate_limiter_t;

pn_status_t pn_ratelimit_init(pn_rate_limiter_t *rl, uint32_t max_requests,
                              uint32_t window_ms, size_t max_keys);
void pn_ratelimit_destroy(pn_rate_limiter_t *rl);
bool pn_ratelimit_allow(pn_rate_limiter_t *rl, const char *key);
void pn_ratelimit_stats(const pn_rate_limiter_t *rl, uint64_t *allowed, uint64_t *denied);

/* Resource guard: global and per-IP active connection limits + byte budgets. */
typedef struct pn_ip_slot pn_ip_slot_t;

typedef struct {
  pthread_mutex_t mu;
  uint32_t max_total_conns;
  uint32_t max_per_ip_conns;
  uint32_t active_total;
  size_t max_message_bytes;
  uint64_t rejected_total;
  uint64_t rejected_per_ip;
  pn_ip_slot_t *slots;
  size_t slot_count;
  size_t slot_cap;
} pn_resource_guard_t;

pn_status_t pn_guard_init(pn_resource_guard_t *g, uint32_t max_total,
                          uint32_t max_per_ip, size_t max_message_bytes);
void pn_guard_destroy(pn_resource_guard_t *g);
pn_status_t pn_guard_acquire(pn_resource_guard_t *g, const char *ip);
void pn_guard_release(pn_resource_guard_t *g, const char *ip);
uint32_t pn_guard_active(const pn_resource_guard_t *g);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_RATELIMIT_H */
