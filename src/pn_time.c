#include "pn_time.h"
#include "pn_tls.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void pn_err_clear(pn_error_t *err) {
  if (!err) return;
  err->code = PN_OK;
  err->message[0] = '\0';
}

pn_status_t pn_err_set(pn_error_t *err, pn_status_t code, const char *fmt, ...) {
  if (err) {
    err->code = code;
    if (fmt) {
      va_list ap;
      va_start(ap, fmt);
      vsnprintf(err->message, sizeof(err->message), fmt, ap);
      va_end(ap);
    } else {
      err->message[0] = '\0';
    }
  }
  return code;
}

const char *pn_status_str(pn_status_t code) {
  switch (code) {
    case PN_OK:                  return "ok";
    case PN_ERR_INVALID_ARG:     return "invalid argument";
    case PN_ERR_NOMEM:           return "out of memory";
    case PN_ERR_IO:              return "I/O error";
    case PN_ERR_TIMEOUT:         return "timeout";
    case PN_ERR_CANCELLED:       return "cancelled";
    case PN_ERR_CLOSED:          return "connection closed";
    case PN_ERR_WOULDBLOCK:      return "would block";
    case PN_ERR_DNS:             return "DNS resolution failed";
    case PN_ERR_CONNECT:         return "connect failed";
    case PN_ERR_TLS:             return "TLS error";
    case PN_ERR_TLS_VERIFY:      return "TLS certificate verification failed";
    case PN_ERR_TLS_UNAVAILABLE: return "TLS backend unavailable";
    case PN_ERR_PROTOCOL:        return "protocol error";
    case PN_ERR_LIMIT_EXCEEDED:  return "limit exceeded";
    case PN_ERR_RATE_LIMITED:    return "rate limited";
    case PN_ERR_NOT_FOUND:       return "not found";
    case PN_ERR_EXISTS:          return "already exists";
    case PN_ERR_INTEGRITY:       return "integrity check failed";
    case PN_ERR_UNSUPPORTED:     return "unsupported";
    case PN_ERR_FULL:            return "full";
    case PN_ERR_EMPTY:           return "empty";
    case PN_ERR_BAD_STATE:       return "bad state";
    case PN_ERR_OVERFLOW:        return "integer overflow";
    case PN_ERR_RPC:             return "RPC error";
    case PN_ERR_PATH:            return "invalid path";
  }
  return "unknown error";
}

size_t pn_strlcpy(char *dst, const char *src, size_t dstsz) {
  if (!src) {
    if (dst && dstsz > 0) dst[0] = '\0';
    return 0;
  }
  size_t srclen = strlen(src);
  if (dst && dstsz > 0) {
    size_t copy = srclen >= dstsz ? dstsz - 1 : srclen;
    memcpy(dst, src, copy);
    dst[copy] = '\0';
  }
  return srclen;
}

int pn_strcasecmp(const char *a, const char *b) {
  if (!a && !b) return 0;
  if (!a) return -1;
  if (!b) return 1;
  while (*a && *b) {
    int ca = tolower((unsigned char)*a);
    int cb = tolower((unsigned char)*b);
    if (ca != cb) return ca - cb;
    a++;
    b++;
  }
  return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int pn_strncasecmp(const char *a, const char *b, size_t n) {
  if (!a && !b) return 0;
  if (!a) return -1;
  if (!b) return 1;
  for (size_t i = 0; i < n; i++) {
    int ca = tolower((unsigned char)a[i]);
    int cb = tolower((unsigned char)b[i]);
    if (ca != cb || ca == 0) return ca - cb;
  }
  return 0;
}

uint64_t pn_now_monotonic_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t pn_now_monotonic_ms(void) {
  return pn_now_monotonic_us() / 1000ULL;
}

uint64_t pn_now_wall_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void pn_sleep_ms(uint32_t ms) {
  struct timespec req;
  req.tv_sec = (time_t)(ms / 1000U);
  req.tv_nsec = (long)(ms % 1000U) * 1000000L;
  while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

uint64_t pn_deadline_after(int32_t timeout_ms) {
  if (timeout_ms <= 0) return 0;
  return pn_now_monotonic_ms() + (uint64_t)timeout_ms;
}

int32_t pn_deadline_remaining_ms(uint64_t deadline_ms) {
  if (deadline_ms == 0) return -1;
  uint64_t now = pn_now_monotonic_ms();
  if (now >= deadline_ms) return 0;
  uint64_t diff = deadline_ms - now;
  return diff > (uint64_t)INT32_MAX ? INT32_MAX : (int32_t)diff;
}

bool pn_deadline_expired(uint64_t deadline_ms) {
  return deadline_ms != 0 && pn_now_monotonic_ms() >= deadline_ms;
}

void pn_cancel_init(pn_cancel_t *tok) {
  if (!tok) return;
  atomic_init(&tok->cancelled, false);
  atomic_init(&tok->wake_fd, -1);
}

void pn_cancel_attach_wake_fd(pn_cancel_t *tok, int wake_fd) {
  if (!tok) return;
  atomic_store(&tok->wake_fd, wake_fd);
  if (atomic_load(&tok->cancelled) && wake_fd >= 0) {
    uint8_t b = 1;
    ssize_t r = write(wake_fd, &b, 1);
    (void)r;
  }
}

void pn_cancel_trigger(pn_cancel_t *tok) {
  if (!tok) return;
  atomic_store(&tok->cancelled, true);
  int fd = atomic_load(&tok->wake_fd);
  if (fd >= 0) {
    uint8_t b = 1;
    ssize_t r = write(fd, &b, 1);
    (void)r;
  }
}

void pn_cancel_reset(pn_cancel_t *tok) {
  if (!tok) return;
  atomic_store(&tok->cancelled, false);
}

bool pn_cancel_is_set(const pn_cancel_t *tok) {
  return tok && atomic_load(&tok->cancelled);
}

static uint32_t rand_u32(void) {
  uint32_t v = 0;
  if (pn_crypto_random_bytes((uint8_t *)&v, sizeof(v)) == PN_OK) {
    return v;
  }
  /* Fallback strictly for non-security jitter if libcrypto is unavailable. */
  uint64_t t = pn_now_monotonic_us();
  v = (uint32_t)(t ^ (t >> 17) ^ ((uint64_t)(uintptr_t)&t >> 4));
  v ^= v << 13;
  v ^= v >> 17;
  v ^= v << 5;
  return v;
}

void pn_backoff_init(pn_backoff_t *b, uint32_t base_ms, uint32_t max_ms,
                     double multiplier, uint32_t max_attempts,
                     pn_jitter_mode_t jitter) {
  if (!b) return;
  b->base_delay_ms = base_ms > 0 ? base_ms : 100U;
  b->max_delay_ms = max_ms >= b->base_delay_ms ? max_ms : b->base_delay_ms;
  b->multiplier = multiplier >= 1.0 ? multiplier : 2.0;
  b->max_attempts = max_attempts;
  b->jitter = jitter;
  b->attempt = 0;
}

void pn_backoff_reset(pn_backoff_t *b) {
  if (b) b->attempt = 0;
}

bool pn_backoff_next(pn_backoff_t *b, uint32_t *out_delay_ms) {
  if (!b || !out_delay_ms) return false;
  if (b->max_attempts > 0 && b->attempt >= b->max_attempts) return false;

  double delay = (double)b->base_delay_ms;
  for (uint32_t i = 0; i < b->attempt; i++) {
    delay *= b->multiplier;
    if (delay >= (double)b->max_delay_ms) {
      delay = (double)b->max_delay_ms;
      break;
    }
  }
  uint32_t cap = delay > (double)b->max_delay_ms ? b->max_delay_ms : (uint32_t)delay;
  if (cap == 0) cap = 1;

  uint32_t final_ms = cap;
  if (b->jitter == PN_JITTER_FULL) {
    final_ms = rand_u32() % (cap + 1U);
  } else if (b->jitter == PN_JITTER_EQUAL) {
    uint32_t half = cap / 2U;
    final_ms = half + (rand_u32() % (half + 1U));
  }
  b->attempt++;
  *out_delay_ms = final_ms;
  return true;
}
