/* POORIA Network localhost performance benchmarks. */
#include "pooria_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void bench_binary_codec(void) {
  const int iters = 100000;
  pn_bin_writer_t w;
  pn_bin_writer_init(&w, 256);
  uint64_t t0 = pn_now_monotonic_us();
  for (int i = 0; i < iters; i++) {
    pn_bin_writer_reset(&w);
    pn_bin_write_u32(&w, (uint32_t)i);
    pn_bin_write_f64(&w, 3.14159265);
    pn_bin_write_str(&w, "pooria-network", 14);
  }
  uint64_t dt = pn_now_monotonic_us() - t0;
  pn_bin_writer_free(&w);
  printf("binary_encode:     %d ops in %.2f ms (%.2f M ops/s)\n",
         iters, (double)dt / 1000.0, (double)iters / (double)dt);
}

static void bench_json_roundtrip(void) {
  const int iters = 25000;
  const char *doc = "{\"service\":\"pooria\",\"tick\":1024,\"players\":[1,2,3,4],\"ok\":true}";
  size_t len = strlen(doc);
  pn_buf_t out;
  pn_buf_init(&out, 1024);
  uint64_t t0 = pn_now_monotonic_us();
  for (int i = 0; i < iters; i++) {
    pn_json_t *v = NULL;
    pn_json_parse(doc, len, 16, &v, NULL);
    pn_buf_clear(&out);
    pn_json_stringify(v, &out, false, NULL);
    pn_json_free(v);
  }
  uint64_t dt = pn_now_monotonic_us() - t0;
  pn_buf_free(&out);
  printf("json_roundtrip:    %d ops in %.2f ms (%.0f ops/s)\n",
         iters, (double)dt / 1000.0, (double)iters * 1e6 / (double)dt);
}

static void bench_crc32_and_frame(void) {
  const int iters = 100000;
  uint8_t payload[256];
  memset(payload, 0x42, sizeof(payload));
  pn_buf_t frame;
  pn_buf_init(&frame, 512);
  pn_bin_frame_t dec;
  uint64_t t0 = pn_now_monotonic_us();
  for (int i = 0; i < iters; i++) {
    pn_buf_clear(&frame);
    pn_bin_frame_encode(1, 0, payload, sizeof(payload), 1024, &frame, NULL);
    pn_bin_frame_decode(frame.data, frame.len, 1024, &dec, NULL);
  }
  uint64_t dt = pn_now_monotonic_us() - t0;
  pn_buf_free(&frame);
  printf("frame_enc_dec_256: %d ops in %.2f ms (%.0f ops/s)\n",
         iters, (double)dt / 1000.0, (double)iters * 1e6 / (double)dt);
}

static void bench_udp_loopback(void) {
  const int iters = 10000;
  pn_sock_t s1 = PN_INVALID_SOCK, s2 = PN_INVALID_SOCK;
  pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &s1, NULL);
  pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &s2, NULL);
  pn_addr_t a2;
  pn_sock_local_addr(&s2, &a2, NULL);
  uint8_t pkt[64] = {0};
  uint8_t rx[64];
  size_t got = 0;
  uint64_t t0 = pn_now_monotonic_us();
  for (int i = 0; i < iters; i++) {
    pn_udp_sendto(&s1, &a2, pkt, sizeof(pkt), NULL);
    pn_udp_recvfrom(&s2, rx, sizeof(rx), 1000, NULL, &got, NULL, NULL);
  }
  uint64_t dt = pn_now_monotonic_us() - t0;
  pn_sock_close(&s1);
  pn_sock_close(&s2);
  printf("udp_loopback_64B:  %d rtt in %.2f ms (%.0f pkt/s, %.1f us/rtt)\n",
         iters, (double)dt / 1000.0, (double)iters * 1e6 / (double)dt, (double)dt / (double)iters);
}

static void bench_ratelimit(void) {
  const int iters = 100000;
  pn_token_bucket_t tb;
  pn_bucket_init(&tb, 1e9, 1e9);
  uint64_t t0 = pn_now_monotonic_us();
  for (int i = 0; i < iters; i++) (void)pn_bucket_allow(&tb, 1.0);
  uint64_t dt = pn_now_monotonic_us() - t0;
  pn_bucket_destroy(&tb);
  printf("token_bucket:      %d ops in %.2f ms (%.2f M ops/s)\n",
         iters, (double)dt / 1000.0, (double)iters / (double)dt);
}

static void ok_route(const pn_http_server_req_t *req, pn_http_server_resp_t *resp, void *ud) {
  (void)req; (void)ud;
  pn_http_resp_set_text(resp, 200, "ok");
}

static void bench_http_keepalive(void) {
  const int iters = 500;
  pn_http_server_cfg_t cfg;
  pn_http_server_cfg_default(&cfg);
  pn_http_server_t *srv = NULL;
  if (pn_http_server_create(&cfg, &srv, NULL) != PN_OK) return;
  pn_http_server_route(srv, "GET", "/ping", ok_route, NULL);
  pn_http_server_start(srv, NULL);

  pn_pool_t pool;
  pn_pool_init(&pool, 4, 4, 30000, 1000);
  pn_http_client_opts_t opts;
  pn_http_client_opts_default(&opts);
  opts.pool = &pool;
  char url[128];
  snprintf(url, sizeof(url), "http://127.0.0.1:%u/ping", pn_http_server_port(srv));

  uint64_t t0 = pn_now_monotonic_us();
  for (int i = 0; i < iters; i++) {
    pn_http_resp_t r;
    pn_http_resp_init(&r);
    pn_http_get(url, &opts, &r, NULL);
    pn_http_resp_free(&r);
  }
  uint64_t dt = pn_now_monotonic_us() - t0;
  printf("http_keepalive:    %d req in %.2f ms (%.0f req/s, %.2f ms/req)\n",
         iters, (double)dt / 1000.0, (double)iters * 1e6 / (double)dt, (double)dt / 1000.0 / (double)iters);

  pn_pool_destroy(&pool);
  pn_http_server_destroy(srv);
}

int main(void) {
  printf("POORIA Network %s Benchmarks (localhost)\n", POORIA_NET_VERSION_STR);
  printf("TLS backend: %s\n\n", pn_tls_backend_name());
  bench_binary_codec();
  bench_json_roundtrip();
  bench_crc32_and_frame();
  bench_udp_loopback();
  bench_ratelimit();
  bench_http_keepalive();
  return 0;
}
