#ifndef POORIA_NET_TIME_H
#define POORIA_NET_TIME_H

#include "pn_types.h"
#include <stdatomic.h>

#ifdef __cplusplus
extern "C" {
#endif

uint64_t pn_now_monotonic_ms(void);
uint64_t pn_now_monotonic_us(void);
uint64_t pn_now_wall_ms(void);
void pn_sleep_ms(uint32_t ms);

/* Deadline helper (monotonic milliseconds; 0 = no deadline). */
uint64_t pn_deadline_after(int32_t timeout_ms);
int32_t pn_deadline_remaining_ms(uint64_t deadline_ms);
bool pn_deadline_expired(uint64_t deadline_ms);

/* Cooperative cancellation token (lock-free, thread-safe). */
typedef struct {
  atomic_bool cancelled;
  atomic_int wake_fd; /* optional pipe/eventfd write end to interrupt poll() */
} pn_cancel_t;

void pn_cancel_init(pn_cancel_t *tok);
void pn_cancel_attach_wake_fd(pn_cancel_t *tok, int wake_fd);
void pn_cancel_trigger(pn_cancel_t *tok);
void pn_cancel_reset(pn_cancel_t *tok);
bool pn_cancel_is_set(const pn_cancel_t *tok);

/* Reconnection / retry backoff strategy with CSPRNG jitter (via OpenSSL when available). */
typedef enum {
  PN_JITTER_NONE = 0,
  PN_JITTER_FULL = 1,
  PN_JITTER_EQUAL = 2
} pn_jitter_mode_t;

typedef struct {
  uint32_t base_delay_ms;
  uint32_t max_delay_ms;
  double multiplier;
  uint32_t max_attempts; /* 0 = unlimited */
  pn_jitter_mode_t jitter;
  uint32_t attempt;      /* internal state, starts at 0 */
} pn_backoff_t;

void pn_backoff_init(pn_backoff_t *b, uint32_t base_ms, uint32_t max_ms,
                     double multiplier, uint32_t max_attempts,
                     pn_jitter_mode_t jitter);
void pn_backoff_reset(pn_backoff_t *b);
/* Returns true and writes next delay_ms, or false when max_attempts exhausted. */
bool pn_backoff_next(pn_backoff_t *b, uint32_t *out_delay_ms);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_TIME_H */
