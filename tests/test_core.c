/* Core unit tests: time, cancel, backoff, buffer, ring, utf8, base64, hex, json, binary, ratelimit, diag. */
#include "pooria_net.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
#define CHECK(cond) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    return 1; \
  } \
  g_pass++; \
} while (0)

static int test_time_backoff_cancel(void) {
  uint64_t t0 = pn_now_monotonic_ms();
  pn_sleep_ms(15);
  uint64_t t1 = pn_now_monotonic_ms();
  CHECK(t1 >= t0 + 10);

  uint64_t dl = pn_deadline_after(100);
  CHECK(!pn_deadline_expired(dl));
  CHECK(pn_deadline_remaining_ms(dl) > 0);

  pn_cancel_t tok;
  pn_cancel_init(&tok);
  CHECK(!pn_cancel_is_set(&tok));
  pn_cancel_trigger(&tok);
  CHECK(pn_cancel_is_set(&tok));
  pn_cancel_reset(&tok);
  CHECK(!pn_cancel_is_set(&tok));

  pn_backoff_t b;
  pn_backoff_init(&b, 50, 200, 2.0, 4, PN_JITTER_NONE);
  uint32_t d = 0;
  CHECK(pn_backoff_next(&b, &d) && d == 50);
  CHECK(pn_backoff_next(&b, &d) && d == 100);
  CHECK(pn_backoff_next(&b, &d) && d == 200);
  CHECK(pn_backoff_next(&b, &d) && d == 200);
  CHECK(!pn_backoff_next(&b, &d));

  pn_backoff_init(&b, 100, 500, 2.0, 3, PN_JITTER_EQUAL);
  CHECK(pn_backoff_next(&b, &d) && d >= 50 && d <= 100);
  return 0;
}

static int test_buffer_codecs(void) {
  const char *vec = "123456789";
  CHECK(pn_crc32((const uint8_t *)vec, 9) == 0xCBF43926u);

  /* Strict UTF-8 */
  CHECK(pn_utf8_valid((const uint8_t *)"hello", 5));
  const uint8_t persian[] = { 0xD8, 0xB3, 0xD9, 0x84, 0xD8, 0xA7, 0xD9, 0x85 };
  CHECK(pn_utf8_valid(persian, sizeof(persian)));
  const uint8_t overlong[] = { 0xC0, 0xAF };
  CHECK(!pn_utf8_valid(overlong, sizeof(overlong)));
  const uint8_t surrogate[] = { 0xED, 0xA0, 0x80 };
  CHECK(!pn_utf8_valid(surrogate, sizeof(surrogate)));

  /* Base64 RFC 4648 */
  char b64[64];
  size_t blen = 0;
  CHECK(pn_base64_encode((const uint8_t *)"foobar", 6, b64, sizeof(b64), &blen) == PN_OK);
  CHECK(strcmp(b64, "Zm9vYmFy") == 0);
  uint8_t dec[64];
  size_t dlen = 0;
  CHECK(pn_base64_decode(b64, blen, dec, sizeof(dec), &dlen) == PN_OK);
  CHECK(dlen == 6 && memcmp(dec, "foobar", 6) == 0);
  CHECK(pn_base64_decode("Zm9vYmF!", 8, dec, sizeof(dec), &dlen) != PN_OK);

  /* Ring buffer wrap-around */
  pn_ring_t r;
  CHECK(pn_ring_init(&r, 8) == PN_OK);
  CHECK(pn_ring_write(&r, (const uint8_t *)"abcdef", 6) == 6);
  uint8_t tmp[8];
  CHECK(pn_ring_read(&r, tmp, 4) == 4 && memcmp(tmp, "abcd", 4) == 0);
  CHECK(pn_ring_write(&r, (const uint8_t *)"123456", 6) == 6);
  CHECK(pn_ring_avail(&r) == 8);
  CHECK(pn_ring_read(&r, tmp, 8) == 8 && memcmp(tmp, "ef123456", 8) == 0);
  pn_ring_free(&r);
  return 0;
}

static int test_json_and_binary(void) {
  const char *src = "{\"name\":\"pooria\",\"n\":42,\"pi\":3.14,\"ok\":true,\"arr\":[1,2,\"\\u0041\"]}";
  pn_json_t *v = NULL;
  pn_error_t err;
  CHECK(pn_json_parse(src, strlen(src), 32, &v, &err) == PN_OK);
  CHECK(strcmp(pn_json_get_str(v, "name", ""), "pooria") == 0);
  CHECK(pn_json_get_int(v, "n", 0) == 42);
  CHECK(fabs(pn_json_get_num(v, "pi", 0.0) - 3.14) < 0.001);
  CHECK(pn_json_get_bool(v, "ok", false) == true);
  pn_json_t *arr = pn_json_get(v, "arr");
  CHECK(arr && arr->type == PN_JSON_ARRAY && arr->as.arr.len == 3);
  pn_json_free(v);

  /* Reject depth bomb */
  char deep[100];
  memset(deep, '[', 40);
  memset(deep + 40, ']', 40);
  deep[80] = '\0';
  CHECK(pn_json_parse(deep, 80, 16, &v, &err) == PN_ERR_LIMIT_EXCEEDED);
  CHECK(pn_json_parse("{\"a\":1} trailing", 16, 16, &v, &err) == PN_ERR_PROTOCOL);

  /* Binary codec roundtrip */
  pn_bin_writer_t w;
  pn_bin_writer_init(&w, 1024);
  CHECK(pn_bin_write_u8(&w, 0xAB) == PN_OK);
  CHECK(pn_bin_write_u16(&w, 0x1234) == PN_OK);
  CHECK(pn_bin_write_u32(&w, 0xDEADBEEFu) == PN_OK);
  CHECK(pn_bin_write_varint(&w, 300000ULL) == PN_OK);
  CHECK(pn_bin_write_f64(&w, 2.718281828) == PN_OK);
  CHECK(pn_bin_write_str(&w, "net", 3) == PN_OK);

  pn_bin_reader_t rd;
  pn_bin_reader_init(&rd, w.buf.data, w.buf.len);
  uint8_t u8 = 0; uint16_t u16 = 0; uint32_t u32 = 0; uint64_t vi = 0; double d = 0;
  const char *sp = NULL; size_t sl = 0;
  CHECK(pn_bin_read_u8(&rd, &u8) == PN_OK && u8 == 0xAB);
  CHECK(pn_bin_read_u16(&rd, &u16) == PN_OK && u16 == 0x1234);
  CHECK(pn_bin_read_u32(&rd, &u32) == PN_OK && u32 == 0xDEADBEEFu);
  CHECK(pn_bin_read_varint(&rd, &vi) == PN_OK && vi == 300000ULL);
  CHECK(pn_bin_read_f64(&rd, &d) == PN_OK && fabs(d - 2.718281828) < 1e-9);
  CHECK(pn_bin_read_str(&rd, &sp, &sl, 16) == PN_OK && sl == 3 && memcmp(sp, "net", 3) == 0);
  CHECK(pn_bin_reader_remaining(&rd) == 0);

  /* Frame encode/decode + tamper detection */
  pn_buf_t frame;
  pn_buf_init(&frame, 2048);
  CHECK(pn_bin_frame_encode(7, 3, w.buf.data, w.buf.len, 1024, &frame, &err) == PN_OK);
  pn_bin_frame_t dec;
  CHECK(pn_bin_frame_decode(frame.data, 4, 1024, &dec, &err) == PN_ERR_WOULDBLOCK);
  CHECK(pn_bin_frame_decode(frame.data, frame.len, 1024, &dec, &err) == PN_OK);
  CHECK(dec.msg_type == 7 && dec.flags == 3 && dec.payload_len == w.buf.len);
  frame.data[PN_BIN_HEADER_LEN] ^= 0x01;
  CHECK(pn_bin_frame_decode(frame.data, frame.len, 1024, &dec, &err) == PN_ERR_INTEGRITY);
  pn_buf_free(&frame);
  pn_bin_writer_free(&w);
  return 0;
}

static int test_ratelimit_and_diag(void) {
  pn_token_bucket_t tb;
  pn_bucket_init(&tb, 100.0, 3.0);
  CHECK(pn_bucket_allow(&tb, 1.0));
  CHECK(pn_bucket_allow(&tb, 1.0));
  CHECK(pn_bucket_allow(&tb, 1.0));
  CHECK(!pn_bucket_allow(&tb, 1.0));
  pn_bucket_destroy(&tb);

  pn_rate_limiter_t rl;
  CHECK(pn_ratelimit_init(&rl, 2, 1000, 16) == PN_OK);
  CHECK(pn_ratelimit_allow(&rl, "127.0.0.1"));
  CHECK(pn_ratelimit_allow(&rl, "127.0.0.1"));
  CHECK(!pn_ratelimit_allow(&rl, "127.0.0.1"));
  CHECK(pn_ratelimit_allow(&rl, "10.0.0.2"));
  uint64_t al = 0, dn = 0;
  pn_ratelimit_stats(&rl, &al, &dn);
  CHECK(al == 3 && dn == 1);
  pn_ratelimit_destroy(&rl);

  pn_resource_guard_t g;
  CHECK(pn_guard_init(&g, 3, 2, 1024) == PN_OK);
  CHECK(pn_guard_acquire(&g, "1.1.1.1") == PN_OK);
  CHECK(pn_guard_acquire(&g, "1.1.1.1") == PN_OK);
  CHECK(pn_guard_acquire(&g, "1.1.1.1") == PN_ERR_RATE_LIMITED);
  CHECK(pn_guard_acquire(&g, "2.2.2.2") == PN_OK);
  CHECK(pn_guard_acquire(&g, "3.3.3.3") == PN_ERR_LIMIT_EXCEEDED);
  pn_guard_release(&g, "1.1.1.1");
  CHECK(pn_guard_active(&g) == 2);
  pn_guard_destroy(&g);

  pn_diag_t diag;
  pn_diag_init(&diag);
  for (int i = 1; i <= 10; i++) pn_diag_record_latency_ms(&diag, (double)i);
  pn_latency_stats_t ls = pn_diag_latency(&diag);
  CHECK(ls.count == 10 && ls.min_ms == 1.0 && ls.max_ms == 10.0 && ls.avg_ms == 5.5);
  pn_buf_t json;
  pn_buf_init(&json, 2048);
  CHECK(pn_diag_report_json(&diag, &json) == PN_OK && strstr((char *)json.data, "p95_ms") != NULL);
  pn_buf_free(&json);
  pn_diag_destroy(&diag);
  return 0;
}

int main(void) {
  if (test_time_backoff_cancel() != 0) return 1;
  if (test_buffer_codecs() != 0) return 1;
  if (test_json_and_binary() != 0) return 1;
  if (test_ratelimit_and_diag() != 0) return 1;
  printf("test_core: PASS (%d assertions)\n", g_pass);
  return 0;
}
