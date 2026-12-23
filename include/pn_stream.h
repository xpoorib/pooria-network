#ifndef POORIA_NET_STREAM_H
#define POORIA_NET_STREAM_H

#include "pn_types.h"
#include "pn_buffer.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Thread-safe bounded byte stream with backpressure (high-water mark). */
typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t can_read;
  pthread_cond_t can_write;
  pn_ring_t ring;
  size_t high_water;
  bool eof;
  pn_status_t err_code;
  uint64_t total_written;
  uint64_t total_read;
} pn_stream_t;

pn_status_t pn_stream_init(pn_stream_t *s, size_t capacity);
void pn_stream_destroy(pn_stream_t *s);
pn_status_t pn_stream_write(pn_stream_t *s, const uint8_t *data, size_t len,
                            int32_t timeout_ms, size_t *out_written);
pn_status_t pn_stream_read(pn_stream_t *s, uint8_t *buf, size_t max_len,
                           int32_t timeout_ms, size_t *out_read);
void pn_stream_close_write(pn_stream_t *s);
void pn_stream_fail(pn_stream_t *s, pn_status_t code);
bool pn_stream_is_backpressured(pn_stream_t *s);

/* Server-Sent Events (SSE) parser & formatter (great for POORIA AI token streaming & POORIA Web). */
typedef struct {
  char event[64];
  char id[64];
  pn_buf_t data;
  int32_t retry_ms; /* -1 if absent */
} pn_sse_event_t;

typedef void (*pn_sse_cb)(const pn_sse_event_t *ev, void *userdata);

typedef struct {
  pn_buf_t line_buf;
  pn_sse_event_t cur;
  bool has_field;
  size_t max_event_bytes;
} pn_sse_parser_t;

void pn_sse_parser_init(pn_sse_parser_t *p, size_t max_event_bytes);
void pn_sse_parser_free(pn_sse_parser_t *p);
pn_status_t pn_sse_parser_feed(pn_sse_parser_t *p, const uint8_t *chunk, size_t len,
                               pn_sse_cb cb, void *userdata, pn_error_t *err);
pn_status_t pn_sse_format(pn_buf_t *out, const char *event, const char *id,
                          const char *data, size_t data_len);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_STREAM_H */
