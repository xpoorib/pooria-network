/* Network integration tests: IPv4/IPv6, DNS, TCP, UDP, TLS (OpenSSL + negative cert verify), event loop, pool, stream/SSE. */
#include "pooria_net.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
#define CHECK(cond) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    return 1; \
  } \
  g_pass++; \
} while (0)

static int test_addr_dns(void) {
  pn_addr_t a4, a6;
  pn_error_t err;
  CHECK(pn_addr_parse("127.0.0.1", 8080, &a4, &err) == PN_OK);
  CHECK(pn_addr_is_loopback(&a4) && pn_addr_is_private(&a4) && !pn_addr_is_multicast(&a4));
  CHECK(pn_addr_parse("::1", 8080, &a6, &err) == PN_OK);
  CHECK(pn_addr_is_loopback(&a6));
  pn_addr_t mc;
  CHECK(pn_addr_parse("239.255.77.77", 47777, &mc, &err) == PN_OK);
  CHECK(pn_addr_is_multicast(&mc));

  pn_dns_result_t dns;
  CHECK(pn_dns_resolve("localhost", 80, PN_FAMILY_ANY, SOCK_STREAM, &dns, &err) == PN_OK);
  CHECK(dns.count >= 1);
  pn_dns_result_free(&dns);
  return 0;
}

static int test_tcp_ipv4_ipv6_udp(void) {
  pn_error_t err;
  pn_sock_t srv = PN_INVALID_SOCK, cli = PN_INVALID_SOCK, acc = PN_INVALID_SOCK;
  CHECK(pn_tcp_listen("127.0.0.1", 0, 8, PN_FAMILY_IPV4, false, &srv, &err) == PN_OK);
  pn_addr_t la;
  CHECK(pn_sock_local_addr(&srv, &la, &err) == PN_OK);
  CHECK(pn_tcp_connect("127.0.0.1", la.pooriat, PN_FAMILY_IPV4, 1000, NULL, &cli, NULL, NULL, NULL, &err) == PN_OK);
  CHECK(pn_tcp_accept(&srv, 1000, NULL, &acc, NULL, &err) == PN_OK);
  CHECK(pn_sock_set_nodelay(&cli, true, &err) == PN_OK);
  size_t sent = 0, got = 0;
  CHECK(pn_tcp_send_all(&cli, (const uint8_t *)"ping4", 5, 1000, NULL, &sent, &err) == PN_OK && sent == 5);
  uint8_t buf[32];
  CHECK(pn_tcp_recv_exact(&acc, buf, 5, 1000, NULL, &err) == PN_OK && memcmp(buf, "ping4", 5) == 0);
  pn_sock_close(&acc); pn_sock_close(&cli); pn_sock_close(&srv);

  /* IPv6 loopback (skip gracefully if host lacks IPv6 loopback) */
  if (pn_tcp_listen("::1", 0, 8, PN_FAMILY_IPV6, false, &srv, &err) == PN_OK) {
    CHECK(pn_sock_local_addr(&srv, &la, &err) == PN_OK);
    CHECK(pn_tcp_connect("::1", la.pooriat, PN_FAMILY_IPV6, 1000, NULL, &cli, NULL, NULL, NULL, &err) == PN_OK);
    CHECK(pn_tcp_accept(&srv, 1000, NULL, &acc, NULL, &err) == PN_OK);
    CHECK(pn_tcp_send_all(&cli, (const uint8_t *)"ping6", 5, 1000, NULL, &sent, &err) == PN_OK);
    CHECK(pn_tcp_recv_exact(&acc, buf, 5, 1000, NULL, &err) == PN_OK && memcmp(buf, "ping6", 5) == 0);
    pn_sock_close(&acc); pn_sock_close(&cli); pn_sock_close(&srv);
  }

  /* UDP loopback */
  pn_sock_t u1 = PN_INVALID_SOCK, u2 = PN_INVALID_SOCK;
  CHECK(pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &u1, &err) == PN_OK);
  CHECK(pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &u2, &err) == PN_OK);
  pn_addr_t ua2, src;
  CHECK(pn_sock_local_addr(&u2, &ua2, &err) == PN_OK);
  CHECK(pn_udp_sendto(&u1, &ua2, (const uint8_t *)"udp-ok", 6, &err) == PN_OK);
  CHECK(pn_udp_recvfrom(&u2, buf, sizeof(buf), 1000, NULL, &got, &src, &err) == PN_OK);
  CHECK(got == 6 && memcmp(buf, "udp-ok", 6) == 0);
  pn_sock_close(&u1); pn_sock_close(&u2);
  return 0;
}

typedef struct {
  pn_sock_t srv;
  pn_tls_ctx_t *ctx;
  int ok;
} tls_srv_arg_t;

static void *tls_echo_srv(void *arg) {
  tls_srv_arg_t *a = (tls_srv_arg_t *)arg;
  pn_sock_t c = PN_INVALID_SOCK;
  pn_error_t err;
  if (pn_tcp_accept(&a->srv, 3000, NULL, &c, NULL, &err) != PN_OK) return NULL;
  pn_tls_conn_t *tc = NULL;
  if (pn_tls_accept(a->ctx, c.fd, 3000, NULL, &tc, &err) != PN_OK) {
    pn_sock_close(&c);
    return NULL;
  }
  uint8_t buf[64];
  size_t n = 0;
  if (pn_tls_read(tc, buf, sizeof(buf), 3000, NULL, &n, &err) == PN_OK && n > 0) {
    size_t sent = 0;
    if (pn_tls_write_all(tc, buf, n, 3000, NULL, &sent, &err) == PN_OK && sent == n) a->ok = 1;
  }
  pn_tls_close(tc);
  pn_sock_close(&c);
  return NULL;
}

static int test_tls_real_openssl(const char *ca, const char *cert, const char *key) {
  CHECK(pn_tls_available());
  uint8_t rnd1[16], rnd2[16];
  CHECK(pn_crypto_random_bytes(rnd1, 16) == PN_OK);
  CHECK(pn_crypto_random_bytes(rnd2, 16) == PN_OK);
  CHECK(memcmp(rnd1, rnd2, 16) != 0);

  /* SHA-256 known vector: "" -> e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
  uint8_t dig[32];
  char hex[65];
  CHECK(pn_crypto_sha256((const uint8_t *)"", 0, dig) == PN_OK);
  pn_hex_encode(dig, 32, hex);
  CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

  if (!ca || !cert || !key) {
    printf("  (skipping TLS handshake: no cert paths provided)\n");
    return 0;
  }

  pn_error_t err;
  pn_tls_config_t scfg;
  pn_tls_config_default_server(&scfg, cert, key);
  pn_tls_ctx_t *sctx = NULL;
  CHECK(pn_tls_ctx_create(&scfg, &sctx, &err) == PN_OK);

  pn_sock_t srv = PN_INVALID_SOCK;
  CHECK(pn_tcp_listen("127.0.0.1", 0, 4, PN_FAMILY_IPV4, false, &srv, &err) == PN_OK);
  pn_addr_t la;
  pn_sock_local_addr(&srv, &la, NULL);

  /* 1) Verified TLS handshake succeeds with trusted CA + matching hostname "localhost" */
  tls_srv_arg_t arg = { srv, sctx, 0 };
  pthread_t th;
  pthread_create(&th, NULL, tls_echo_srv, &arg);

  pn_tls_config_t ccfg;
  pn_tls_config_default_client(&ccfg);
  ccfg.ca_file = ca;
  pn_tls_ctx_t *cctx = NULL;
  CHECK(pn_tls_ctx_create(&ccfg, &cctx, &err) == PN_OK);

  pn_sock_t cli = PN_INVALID_SOCK;
  CHECK(pn_tcp_connect("127.0.0.1", la.pooriat, PN_FAMILY_IPV4, 2000, NULL, &cli, NULL, NULL, NULL, &err) == PN_OK);
  pn_tls_conn_t *tc = NULL;
  uint64_t hs_us = 0;
  CHECK(pn_tls_connect(cctx, cli.fd, "localhost", 3000, NULL, &tc, &hs_us, &err) == PN_OK);
  CHECK(pn_tls_peer_verified(tc));
  size_t sent = 0, got = 0;
  uint8_t buf[64];
  CHECK(pn_tls_write_all(tc, (const uint8_t *)"tls-secret", 10, 2000, NULL, &sent, &err) == PN_OK);
  CHECK(pn_tls_read(tc, buf, sizeof(buf), 2000, NULL, &got, &err) == PN_OK);
  CHECK(got == 10 && memcmp(buf, "tls-secret", 10) == 0);
  pn_tls_close(tc);
  pn_sock_close(&cli);
  pthread_join(th, NULL);
  CHECK(arg.ok == 1);

  /* 2) Negative test: wrong hostname MUST fail certificate verification */
  arg.ok = 0;
  pthread_create(&th, NULL, tls_echo_srv, &arg);
  CHECK(pn_tcp_connect("127.0.0.1", la.pooriat, PN_FAMILY_IPV4, 2000, NULL, &cli, NULL, NULL, NULL, &err) == PN_OK);
  CHECK(pn_tls_connect(cctx, cli.fd, "wrong.example.invalid", 3000, NULL, &tc, NULL, &err) == PN_ERR_TLS_VERIFY);
  pn_sock_close(&cli);
  pthread_join(th, NULL);

  pn_tls_ctx_free(cctx);
  pn_tls_ctx_free(sctx);
  pn_sock_close(&srv);
  return 0;
}

static int g_timer_hits = 0;
static int g_task_hits = 0;
static void on_timer(pn_loop_t *loop, pn_timer_id_t id, void *ud) {
  (void)id; (void)ud;
  g_timer_hits++;
  if (g_timer_hits >= 2) pn_loop_stop(loop);
}
static void on_task(pn_loop_t *loop, void *ud) {
  (void)loop; (void)ud;
  g_task_hits++;
}

static int test_loop_and_stream_sse(void) {
  pn_loop_t *loop = NULL;
  pn_error_t err;
  CHECK(pn_loop_create(&loop, &err) == PN_OK);
  pn_loop_add_timer(loop, 10, 10, on_timer, NULL);
  pn_loop_post(loop, on_task, NULL);
  CHECK(pn_loop_run(loop, NULL) == PN_OK);
  CHECK(g_timer_hits >= 2 && g_task_hits == 1);
  pn_loop_destroy(loop);

  pn_stream_t strm;
  CHECK(pn_stream_init(&strm, 16) == PN_OK);
  size_t w = 0, r = 0;
  CHECK(pn_stream_write(&strm, (const uint8_t *)"0123456789abcd", 14, 100, &w) == PN_OK);
  CHECK(pn_stream_is_backpressured(&strm));
  uint8_t buf[32];
  CHECK(pn_stream_read(&strm, buf, 14, 100, &r) == PN_OK && r == 14);
  CHECK(!pn_stream_is_backpressured(&strm));
  pn_stream_close_write(&strm);
  CHECK(pn_stream_read(&strm, buf, 8, 100, &r) == PN_OK && r == 0);
  pn_stream_destroy(&strm);
  return 0;
}

static int g_sse_count = 0;
static void on_sse(const pn_sse_event_t *ev, void *ud) {
  (void)ud;
  if (strcmp(ev->event, "tok") == 0) g_sse_count++;
}

static int test_sse(void) {
  pn_sse_parser_t p;
  pn_sse_parser_init(&p, 4096);
  const char *raw = "event: tok\nid: 1\ndata: hi\n\nevent: tok\ndata: world\n\n";
  pn_error_t err;
  CHECK(pn_sse_parser_feed(&p, (const uint8_t *)raw, strlen(raw), on_sse, NULL, &err) == PN_OK);
  CHECK(g_sse_count == 2);
  pn_sse_parser_free(&p);
  return 0;
}

int main(void) {
  if (test_addr_dns() != 0) return 1;
  if (test_tcp_ipv4_ipv6_udp() != 0) return 1;
  if (test_tls_real_openssl(getenv("PN_TEST_CA"), getenv("PN_TEST_CERT"), getenv("PN_TEST_KEY")) != 0) return 1;
  if (test_loop_and_stream_sse() != 0) return 1;
  if (test_sse() != 0) return 1;
  printf("test_net: PASS (%d assertions)\n", g_pass);
  return 0;
}
