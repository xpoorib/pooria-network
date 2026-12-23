#include "pn_ratelimit.h"
#include "pn_time.h"

#include <stdlib.h>
#include <string.h>

void pn_bucket_init(pn_token_bucket_t *b, double rate_per_sec, double burst) {
  pthread_mutex_init(&b->mu, NULL);
  b->refill_per_sec = rate_per_sec > 0.0 ? rate_per_sec : 1.0;
  b->capacity = burst > 0.0 ? burst : b->refill_per_sec;
  b->tokens = b->capacity;
  b->last_us = pn_now_monotonic_us();
}

void pn_bucket_destroy(pn_token_bucket_t *b) {
  if (b) pthread_mutex_destroy(&b->mu);
}

static void bucket_refill_locked(pn_token_bucket_t *b) {
  uint64_t now = pn_now_monotonic_us();
  if (now > b->last_us) {
    double dt = (double)(now - b->last_us) / 1000000.0;
    b->tokens += dt * b->refill_per_sec;
    if (b->tokens > b->capacity) b->tokens = b->capacity;
    b->last_us = now;
  }
}

bool pn_bucket_allow(pn_token_bucket_t *b, double cost) {
  if (!b || cost < 0.0) return false;
  pthread_mutex_lock(&b->mu);
  bucket_refill_locked(b);
  bool ok = (b->tokens >= cost);
  if (ok) b->tokens -= cost;
  pthread_mutex_unlock(&b->mu);
  return ok;
}

double pn_bucket_available(pn_token_bucket_t *b) {
  if (!b) return 0.0;
  pthread_mutex_lock(&b->mu);
  bucket_refill_locked(b);
  double t = b->tokens;
  pthread_mutex_unlock(&b->mu);
  return t;
}

/* Sliding-window per-key limiter */
struct pn_ratelimit_entry {
  char key[64];
  uint64_t window_start_ms;
  uint32_t prev_count;
  uint32_t cur_count;
  uint64_t last_seen_ms;
};

pn_status_t pn_ratelimit_init(pn_rate_limiter_t *rl, uint32_t max_requests,
                              uint32_t window_ms, size_t max_keys) {
  if (!rl || max_requests == 0 || window_ms == 0) return PN_ERR_INVALID_ARG;
  memset(rl, 0, sizeof(*rl));
  pthread_mutex_init(&rl->mu, NULL);
  rl->max_requests = max_requests;
  rl->window_ms = window_ms;
  rl->max_keys = max_keys > 0 ? max_keys : 4096;
  rl->entry_cap = rl->max_keys < 64 ? rl->max_keys : 64;
  rl->entries = (pn_ratelimit_entry_t *)calloc(rl->entry_cap, sizeof(*rl->entries));
  return rl->entries ? PN_OK : PN_ERR_NOMEM;
}

void pn_ratelimit_destroy(pn_rate_limiter_t *rl) {
  if (!rl) return;
  free(rl->entries);
  rl->entries = NULL;
  pthread_mutex_destroy(&rl->mu);
}

bool pn_ratelimit_allow(pn_rate_limiter_t *rl, const char *key) {
  if (!rl || !key) return false;
  uint64_t now = pn_now_monotonic_ms();
  pthread_mutex_lock(&rl->mu);

  pn_ratelimit_entry_t *e = NULL;
  size_t oldest_idx = 0;
  uint64_t oldest_ms = UINT64_MAX;

  for (size_t i = 0; i < rl->entry_count; i++) {
    if (strcmp(rl->entries[i].key, key) == 0) {
      e = &rl->entries[i];
      break;
    }
    if (rl->entries[i].last_seen_ms < oldest_ms) {
      oldest_ms = rl->entries[i].last_seen_ms;
      oldest_idx = i;
    }
  }

  if (!e) {
    if (rl->entry_count < rl->entry_cap) {
      e = &rl->entries[rl->entry_count++];
    } else if (rl->entry_cap < rl->max_keys) {
      size_t ncap = rl->entry_cap * 2;
      if (ncap > rl->max_keys) ncap = rl->max_keys;
      pn_ratelimit_entry_t *ne = (pn_ratelimit_entry_t *)realloc(rl->entries, ncap * sizeof(*ne));
      if (ne) {
        rl->entries = ne;
        rl->entry_cap = ncap;
        e = &rl->entries[rl->entry_count++];
      } else {
        e = &rl->entries[oldest_idx];
      }
    } else {
      e = &rl->entries[oldest_idx];
    }
    memset(e, 0, sizeof(*e));
    pn_strlcpy(e->key, key, sizeof(e->key));
    e->window_start_ms = now;
  }

  uint64_t elapsed = now - e->window_start_ms;
  if (elapsed >= (uint64_t)rl->window_ms * 2ULL) {
    e->prev_count = 0;
    e->cur_count = 0;
    e->window_start_ms = now;
    elapsed = 0;
  } else if (elapsed >= rl->window_ms) {
    e->prev_count = e->cur_count;
    e->cur_count = 0;
    e->window_start_ms += rl->window_ms;
    elapsed = now - e->window_start_ms;
  }

  double weight = 1.0 - ((double)elapsed / (double)rl->window_ms);
  if (weight < 0.0) weight = 0.0;
  double est = (double)e->prev_count * weight + (double)e->cur_count;

  bool allow = (est + 1.0 <= (double)rl->max_requests);
  e->last_seen_ms = now;
  if (allow) {
    e->cur_count++;
    rl->total_allowed++;
  } else {
    rl->total_denied++;
  }

  pthread_mutex_unlock(&rl->mu);
  return allow;
}

void pn_ratelimit_stats(const pn_rate_limiter_t *rl, uint64_t *allowed, uint64_t *denied) {
  if (!rl) return;
  if (allowed) *allowed = rl->total_allowed;
  if (denied) *denied = rl->total_denied;
}

/* Resource guard */
struct pn_ip_slot {
  char ip[64];
  uint32_t active;
};

pn_status_t pn_guard_init(pn_resource_guard_t *g, uint32_t max_total,
                          uint32_t max_per_ip, size_t max_message_bytes) {
  if (!g) return PN_ERR_INVALID_ARG;
  memset(g, 0, sizeof(*g));
  pthread_mutex_init(&g->mu, NULL);
  g->max_total_conns = max_total > 0 ? max_total : PN_DEFAULT_MAX_CONNS;
  g->max_per_ip_conns = max_per_ip > 0 ? max_per_ip : PN_DEFAULT_MAX_PER_IP;
  g->max_message_bytes = max_message_bytes > 0 ? max_message_bytes : PN_MAX_RPC_MSG_BYTES;
  g->slot_cap = 64;
  g->slots = (pn_ip_slot_t *)calloc(g->slot_cap, sizeof(*g->slots));
  return g->slots ? PN_OK : PN_ERR_NOMEM;
}

void pn_guard_destroy(pn_resource_guard_t *g) {
  if (!g) return;
  free(g->slots);
  g->slots = NULL;
  pthread_mutex_destroy(&g->mu);
}

pn_status_t pn_guard_acquire(pn_resource_guard_t *g, const char *ip) {
  if (!g) return PN_ERR_INVALID_ARG;
  const char *key = (ip && *ip) ? ip : "unknown";
  pthread_mutex_lock(&g->mu);
  if (g->active_total >= g->max_total_conns) {
    g->rejected_total++;
    pthread_mutex_unlock(&g->mu);
    return PN_ERR_LIMIT_EXCEEDED;
  }
  pn_ip_slot_t *slot = NULL;
  pn_ip_slot_t *empty = NULL;
  for (size_t i = 0; i < g->slot_count; i++) {
    if (g->slots[i].active == 0 && !empty) empty = &g->slots[i];
    if (g->slots[i].active > 0 && strcmp(g->slots[i].ip, key) == 0) {
      slot = &g->slots[i];
      break;
    }
  }
  if (slot && slot->active >= g->max_per_ip_conns) {
    g->rejected_per_ip++;
    pthread_mutex_unlock(&g->mu);
    return PN_ERR_RATE_LIMITED;
  }
  if (!slot) {
    if (empty) {
      slot = empty;
    } else {
      if (g->slot_count == g->slot_cap) {
        size_t ncap = g->slot_cap * 2;
        pn_ip_slot_t *ns = (pn_ip_slot_t *)realloc(g->slots, ncap * sizeof(*ns));
        if (!ns) {
          pthread_mutex_unlock(&g->mu);
          return PN_ERR_NOMEM;
        }
        g->slots = ns;
        g->slot_cap = ncap;
      }
      slot = &g->slots[g->slot_count++];
    }
    pn_strlcpy(slot->ip, key, sizeof(slot->ip));
    slot->active = 0;
  }
  slot->active++;
  g->active_total++;
  pthread_mutex_unlock(&g->mu);
  return PN_OK;
}

void pn_guard_release(pn_resource_guard_t *g, const char *ip) {
  if (!g) return;
  const char *key = (ip && *ip) ? ip : "unknown";
  pthread_mutex_lock(&g->mu);
  for (size_t i = 0; i < g->slot_count; i++) {
    if (g->slots[i].active > 0 && strcmp(g->slots[i].ip, key) == 0) {
      g->slots[i].active--;
      if (g->active_total > 0) g->active_total--;
      break;
    }
  }
  pthread_mutex_unlock(&g->mu);
}

uint32_t pn_guard_active(const pn_resource_guard_t *g) {
  if (!g) return 0;
  return g->active_total;
}
