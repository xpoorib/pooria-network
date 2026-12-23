#include "pn_stream.h"
#include "pn_time.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void make_abs_timeout(int32_t timeout_ms, struct timespec *ts) {
  clock_gettime(CLOCK_REALTIME, ts);
  ts->tv_sec += timeout_ms / 1000;
  ts->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
  if (ts->tv_nsec >= 1000000000L) {
    ts->tv_sec += 1;
    ts->tv_nsec -= 1000000000L;
  }
}

pn_status_t pn_stream_init(pn_stream_t *s, size_t capacity) {
  if (!s || capacity == 0) return PN_ERR_INVALID_ARG;
  memset(s, 0, sizeof(*s));
  pn_status_t st = pn_ring_init(&s->ring, capacity);
  if (st != PN_OK) return st;
  pthread_mutex_init(&s->mu, NULL);
  pthread_cond_init(&s->can_read, NULL);
  pthread_cond_init(&s->can_write, NULL);
  s->high_water = (capacity * 3) / 4;
  if (s->high_water == 0) s->high_water = capacity;
  s->err_code = PN_OK;
  return PN_OK;
}

void pn_stream_destroy(pn_stream_t *s) {
  if (!s) return;
  pn_ring_free(&s->ring);
  pthread_cond_destroy(&s->can_read);
  pthread_cond_destroy(&s->can_write);
  pthread_mutex_destroy(&s->mu);
}

pn_status_t pn_stream_write(pn_stream_t *s, const uint8_t *data, size_t len,
                            int32_t timeout_ms, size_t *out_written) {
  if (out_written) *out_written = 0;
  if (!s || (len > 0 && !data)) return PN_ERR_INVALID_ARG;
  struct timespec ts;
  if (timeout_ms > 0) make_abs_timeout(timeout_ms, &ts);

  pthread_mutex_lock(&s->mu);
  size_t done = 0;
  while (done < len) {
    if (s->err_code != PN_OK) {
      pn_status_t e = s->err_code;
      pthread_mutex_unlock(&s->mu);
      return e;
    }
    if (s->eof) {
      pthread_mutex_unlock(&s->mu);
      return PN_ERR_CLOSED;
    }
    size_t w = pn_ring_write(&s->ring, data + done, len - done);
    if (w > 0) {
      done += w;
      s->total_written += w;
      if (out_written) *out_written = done;
      pthread_cond_signal(&s->can_read);
      continue;
    }
    if (timeout_ms == 0) {
      pthread_mutex_unlock(&s->mu);
      return done > 0 ? PN_OK : PN_ERR_WOULDBLOCK;
    }
    int r = (timeout_ms > 0)
      ? pthread_cond_timedwait(&s->can_write, &s->mu, &ts)
      : pthread_cond_wait(&s->can_write, &s->mu);
    if (r == ETIMEDOUT) {
      pthread_mutex_unlock(&s->mu);
      return done > 0 ? PN_OK : PN_ERR_TIMEOUT;
    }
  }
  pthread_mutex_unlock(&s->mu);
  return PN_OK;
}

pn_status_t pn_stream_read(pn_stream_t *s, uint8_t *buf, size_t max_len,
                           int32_t timeout_ms, size_t *out_read) {
  if (out_read) *out_read = 0;
  if (!s || !buf || max_len == 0) return PN_ERR_INVALID_ARG;
  struct timespec ts;
  if (timeout_ms > 0) make_abs_timeout(timeout_ms, &ts);

  pthread_mutex_lock(&s->mu);
  for (;;) {
    size_t n = pn_ring_read(&s->ring, buf, max_len);
    if (n > 0) {
      s->total_read += n;
      if (out_read) *out_read = n;
      pthread_cond_signal(&s->can_write);
      pthread_mutex_unlock(&s->mu);
      return PN_OK;
    }
    if (s->err_code != PN_OK) {
      pn_status_t e = s->err_code;
      pthread_mutex_unlock(&s->mu);
      return e;
    }
    if (s->eof) {
      pthread_mutex_unlock(&s->mu);
      return PN_OK; /* out_read == 0 signals EOF */
    }
    if (timeout_ms == 0) {
      pthread_mutex_unlock(&s->mu);
      return PN_ERR_WOULDBLOCK;
    }
    int r = (timeout_ms > 0)
      ? pthread_cond_timedwait(&s->can_read, &s->mu, &ts)
      : pthread_cond_wait(&s->can_read, &s->mu);
    if (r == ETIMEDOUT) {
      pthread_mutex_unlock(&s->mu);
      return PN_ERR_TIMEOUT;
    }
  }
}

void pn_stream_close_write(pn_stream_t *s) {
  if (!s) return;
  pthread_mutex_lock(&s->mu);
  s->eof = true;
  pthread_cond_broadcast(&s->can_read);
  pthread_cond_broadcast(&s->can_write);
  pthread_mutex_unlock(&s->mu);
}

void pn_stream_fail(pn_stream_t *s, pn_status_t code) {
  if (!s) return;
  pthread_mutex_lock(&s->mu);
  s->err_code = code;
  pthread_cond_broadcast(&s->can_read);
  pthread_cond_broadcast(&s->can_write);
  pthread_mutex_unlock(&s->mu);
}

bool pn_stream_is_backpressured(pn_stream_t *s) {
  if (!s) return false;
  pthread_mutex_lock(&s->mu);
  bool bp = (pn_ring_avail(&s->ring) >= s->high_water);
  pthread_mutex_unlock(&s->mu);
  return bp;
}

/* --- SSE Parser & Formatter --- */
static void sse_reset_event(pn_sse_parser_t *p) {
  p->cur.event[0] = '\0';
  p->cur.id[0] = '\0';
  pn_buf_clear(&p->cur.data);
  p->cur.retry_ms = -1;
  p->has_field = false;
}

void pn_sse_parser_init(pn_sse_parser_t *p, size_t max_event_bytes) {
  if (!p) return;
  memset(p, 0, sizeof(*p));
  p->max_event_bytes = max_event_bytes > 0 ? max_event_bytes : (1024U * 1024U);
  pn_buf_init(&p->line_buf, p->max_event_bytes);
  pn_buf_init(&p->cur.data, p->max_event_bytes);
  p->cur.retry_ms = -1;
}

void pn_sse_parser_free(pn_sse_parser_t *p) {
  if (!p) return;
  pn_buf_free(&p->line_buf);
  pn_buf_free(&p->cur.data);
}

static void sse_dispatch_line(pn_sse_parser_t *p, const char *line, size_t len,
                              pn_sse_cb cb, void *userdata) {
  if (len == 0) {
    if (p->has_field && cb) {
      if (p->cur.data.len > 0 && p->cur.data.data[p->cur.data.len - 1] == '\n') {
        p->cur.data.len--;
        p->cur.data.data[p->cur.data.len] = '\0';
      }
      cb(&p->cur, userdata);
    }
    sse_reset_event(p);
    return;
  }
  if (line[0] == ':') return; /* comment / keep-alive */

  const char *colon = (const char *)memchr(line, ':', len);
  const char *field = line;
  size_t flen = colon ? (size_t)(colon - line) : len;
  const char *val = colon ? colon + 1 : "";
  size_t vlen = colon ? (len - flen - 1) : 0;
  if (vlen > 0 && val[0] == ' ') { val++; vlen--; }

  if (flen == 5 && memcmp(field, "event", 5) == 0) {
    size_t cpy = vlen >= sizeof(p->cur.event) ? sizeof(p->cur.event) - 1 : vlen;
    memcpy(p->cur.event, val, cpy);
    p->cur.event[cpy] = '\0';
    p->has_field = true;
  } else if (flen == 2 && memcmp(field, "id", 2) == 0) {
    size_t cpy = vlen >= sizeof(p->cur.id) ? sizeof(p->cur.id) - 1 : vlen;
    memcpy(p->cur.id, val, cpy);
    p->cur.id[cpy] = '\0';
    p->has_field = true;
  } else if (flen == 4 && memcmp(field, "data", 4) == 0) {
    (void)pn_buf_append(&p->cur.data, val, vlen);
    (void)pn_buf_append_byte(&p->cur.data, '\n');
    p->has_field = true;
  } else if (flen == 5 && memcmp(field, "retry", 5) == 0) {
    char tmp[32];
    size_t cpy = vlen >= sizeof(tmp) ? sizeof(tmp) - 1 : vlen;
    memcpy(tmp, val, cpy);
    tmp[cpy] = '\0';
    int rv = atoi(tmp);
    if (rv >= 0) p->cur.retry_ms = rv;
    p->has_field = true;
  }
}

pn_status_t pn_sse_parser_feed(pn_sse_parser_t *p, const uint8_t *chunk, size_t len,
                               pn_sse_cb cb, void *userdata, pn_error_t *err) {
  pn_err_clear(err);
  if (!p || (len > 0 && !chunk)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid SSE input");
  for (size_t i = 0; i < len; i++) {
    uint8_t c = chunk[i];
    if (c == '\r') continue;
    if (c == '\n') {
      const char *line = p->line_buf.data ? (const char *)p->line_buf.data : "";
      sse_dispatch_line(p, line, p->line_buf.len, cb, userdata);
      pn_buf_clear(&p->line_buf);
    } else {
      pn_status_t st = pn_buf_append_byte(&p->line_buf, c);
      if (st != PN_OK) return pn_err_set(err, st, "SSE line exceeds limit");
    }
  }
  return PN_OK;
}

pn_status_t pn_sse_format(pn_buf_t *out, const char *event, const char *id,
                          const char *data, size_t data_len) {
  if (!out || (!data && data_len > 0)) return PN_ERR_INVALID_ARG;
  if (event && *event) {
    pn_status_t st = pn_buf_appendf(out, "event: %s\n", event);
    if (st != PN_OK) return st;
  }
  if (id && *id) {
    pn_status_t st = pn_buf_appendf(out, "id: %s\n", id);
    if (st != PN_OK) return st;
  }
  size_t pos = 0;
  while (pos < data_len) {
    const char *nl = (const char *)memchr(data + pos, '\n', data_len - pos);
    size_t l = nl ? (size_t)(nl - (data + pos)) : (data_len - pos);
    if (l > 0 && data[pos + l - 1] == '\r') l--;
    pn_status_t st = pn_buf_append_str(out, "data: ");
    if (st != PN_OK) return st;
    st = pn_buf_append(out, data + pos, l);
    if (st != PN_OK) return st;
    st = pn_buf_append_byte(out, '\n');
    if (st != PN_OK) return st;
    if (!nl) break;
    pos = (size_t)(nl - data) + 1;
  }
  return pn_buf_append_byte(out, '\n');
}
