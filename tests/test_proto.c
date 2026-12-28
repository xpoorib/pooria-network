/* Protocol integration tests: HTTP/HTTPS client & server, pooling, WS, JSON-RPC 2.0, LAN discovery, file transfer, multiplayer, msg server. */
#include "pooria_net.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int g_pass = 0;
#define CHECK(cond) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    return 1; \
  } \
  g_pass++; \
} while (0)

static void route_user(const pn_http_server_req_t *req, pn_http_server_resp_t *resp, void *ud) {
  (void)ud;
  const char *id = pn_http_req_param(req, "id");
  char qval[64] = {0};
  pn_http_query_get(req->query, "fmt", qval, sizeof(qval));
  char out[256];
  snprintf(out, sizeof(out), "{\"id\":\"%s\",\"fmt\":\"%s\"}", id ? id : "", qval);
  pn_http_resp_set_json(resp, 200, out);
}

static void route_echo(const pn_http_server_req_t *req, pn_http_server_resp_t *resp, void *ud) {
  (void)ud;
  pn_http_resp_set_bytes(resp, 200, "application/json", req->body.data, req->body.len);
}

static int test_http_and_https(const char *ca, const char *cert, const char *key) {
  pn_error_t err;
  /* URL validation & CRLF injection protection */
  pn_url_t u;
  CHECK(pn_url_parse("https://[::1]:8443/api/v1?x=1", &u, &err) == PN_OK);
  CHECK(u.is_tls && u.pooriat == 8443 && strcmp(u.host, "::1") == 0 && strcmp(u.query, "x=1") == 0);
  CHECK(pn_url_parse("ftp://example.com/a", &u, &err) == PN_ERR_UNSUPPORTED);
  CHECK(pn_url_parse("http://localhost/\r\nInjected: 1", &u, &err) == PN_ERR_PROTOCOL);

  pn_http_headers_t hdrs;
  pn_http_headers_init(&hdrs);
  CHECK(pn_http_headers_set(&hdrs, "X-Bad", "ok\r\nEvil: 1", &err) == PN_ERR_PROTOCOL);
  pn_http_headers_free(&hdrs);

  /* HTTP server + keep-alive pool */
  pn_http_server_cfg_t cfg;
  pn_http_server_cfg_default(&cfg);
  pn_http_server_t *srv = NULL;
  CHECK(pn_http_server_create(&cfg, &srv, &err) == PN_OK);
  CHECK(pn_http_server_route(srv, "GET", "/users/:id", route_user, NULL) == PN_OK);
  CHECK(pn_http_server_route(srv, "POST", "/echo", route_echo, NULL) == PN_OK);
  CHECK(pn_http_server_start(srv, &err) == PN_OK);

  pn_pool_t pool;
  pn_pool_init(&pool, 4, 4, 15000, 50);
  pn_http_client_opts_t opts;
  pn_http_client_opts_default(&opts);
  opts.pool = &pool;

  char url[128];
  snprintf(url, sizeof(url), "http://127.0.0.1:%u/users/42?fmt=json", pn_http_server_port(srv));
  pn_http_resp_t r1, r2;
  pn_http_resp_init(&r1); pn_http_resp_init(&r2);
  CHECK(pn_http_get(url, &opts, &r1, &err) == PN_OK && r1.status == 200);
  CHECK(strstr((char *)r1.body.data, "\"id\":\"42\"") != NULL);
  CHECK(strstr((char *)r1.body.data, "\"fmt\":\"json\"") != NULL);
  CHECK(pn_http_headers_get(&r1.headers, "X-Content-Type-Options") != NULL);
  CHECK(pn_http_get(url, &opts, &r2, &err) == PN_OK && r2.status == 200);
  CHECK(r2.reused_conn == true);
  pn_http_resp_free(&r1); pn_http_resp_free(&r2);

  /* POST JSON */
  snprintf(url, sizeof(url), "http://127.0.0.1:%u/echo", pn_http_server_port(srv));
  pn_http_resp_init(&r1);
  CHECK(pn_http_post_json(url, "{\"hello\":\"pooria\"}", &opts, &r1, &err) == PN_OK);
  CHECK(r1.status == 200 && strstr((char *)r1.body.data, "pooria") != NULL);
  pn_http_resp_free(&r1);

  pn_pool_destroy(&pool);
  pn_http_server_destroy(srv);

  /* HTTPS server + verified client */
  if (ca && cert && key) {
    pn_http_server_cfg_default(&cfg);
    cfg.cert_file = cert;
    cfg.key_file = key;
    CHECK(pn_http_server_create(&cfg, &srv, &err) == PN_OK);
    pn_http_server_route(srv, "GET", "/users/:id", route_user, NULL);
    CHECK(pn_http_server_start(srv, &err) == PN_OK);

    pn_http_client_opts_default(&opts);
    opts.ca_file = ca;
    snprintf(url, sizeof(url), "https://localhost:%u/users/99?fmt=tls", pn_http_server_port(srv));
    pn_http_resp_init(&r1);
    CHECK(pn_http_get(url, &opts, &r1, &err) == PN_OK && r1.status == 200);
    CHECK(strstr((char *)r1.body.data, "\"id\":\"99\"") != NULL);
    pn_http_resp_free(&r1);

    /* Without CA file, verification MUST fail by default */
    pn_http_client_opts_default(&opts);
    pn_http_resp_init(&r1);
    CHECK(pn_http_get(url, &opts, &r1, &err) != PN_OK);
    pn_http_resp_free(&r1);
    pn_http_server_destroy(srv);
  }
  return 0;
}

static void *ws_echo_thread(void *arg) {
  pn_sock_t *srv = (pn_sock_t *)arg;
  pn_sock_t cli = PN_INVALID_SOCK;
  pn_error_t err;
  if (pn_tcp_accept(srv, 3000, NULL, &cli, NULL, &err) != PN_OK) return NULL;
  pn_ws_conn_t *ws = NULL;
  char path[128];
  if (pn_ws_accept(cli, NULL, NULL, path, sizeof(path), &ws, &err) != PN_OK) {
    pn_sock_close(&cli);
    return NULL;
  }
  pn_ws_opcode_t op;
  pn_buf_t rx;
  pn_buf_init(&rx, 65536);
  if (pn_ws_recv(ws, &op, &rx, 3000, NULL, &err) == PN_OK) {
    pn_ws_send_text(ws, (const char *)rx.data, rx.len, 2000, NULL);
  }
  pn_buf_free(&rx);
  pn_ws_close(ws);
  return NULL;
}

static int test_websocket(void) {
  /* RFC 6455 §1.3 official test vector */
  char acc[32];
  CHECK(pn_ws_compute_accept("dGhlIHNhbXBsZSBub25jZQ==", acc) == PN_OK);
  CHECK(strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);

  pn_sock_t srv = PN_INVALID_SOCK;
  pn_error_t err;
  CHECK(pn_tcp_listen("127.0.0.1", 0, 4, PN_FAMILY_IPV4, false, &srv, &err) == PN_OK);
  pn_addr_t la;
  pn_sock_local_addr(&srv, &la, NULL);

  pthread_t th;
  pthread_create(&th, NULL, ws_echo_thread, &srv);

  char url[128];
  snprintf(url, sizeof(url), "ws://127.0.0.1:%u/chat", la.pooriat);
  pn_ws_conn_t *ws = NULL;
  CHECK(pn_ws_connect(url, NULL, &ws, &err) == PN_OK);
  CHECK(pn_ws_send_text(ws, "hello-ws", 8, 2000, &err) == PN_OK);
  pn_ws_opcode_t op;
  pn_buf_t rx;
  pn_buf_init(&rx, 4096);
  CHECK(pn_ws_recv(ws, &op, &rx, 2000, NULL, &err) == PN_OK);
  CHECK(op == PN_WS_OP_TEXT && rx.len == 8 && memcmp(rx.data, "hello-ws", 8) == 0);
  pn_buf_free(&rx);
  pn_ws_send_close(ws, 1000, "done", 1000);
  pn_ws_close(ws);
  pthread_join(th, NULL);
  pn_sock_close(&srv);
  return 0;
}

static pn_status_t rpc_add(const pn_json_t *params, pn_json_t **out_result,
                           int *out_err, char *err_msg, size_t err_sz, void *ud) {
  (void)ud; (void)out_err; (void)err_msg; (void)err_sz;
  int64_t a = pn_json_get_int(params, "a", 0);
  int64_t b = pn_json_get_int(params, "b", 0);
  *out_result = pn_json_int(a + b);
  return PN_OK;
}

typedef struct {
  pn_sock_t srv;
  pn_rpc_registry_t *reg;
} rpc_arg_t;

static void *rpc_srv_thread(void *arg) {
  rpc_arg_t *ra = (rpc_arg_t *)arg;
  pn_sock_t cli = PN_INVALID_SOCK;
  if (pn_tcp_accept(&ra->srv, 3000, NULL, &cli, NULL, NULL) == PN_OK) {
    pn_rpc_serve_fd(ra->reg, cli.fd, 3000, NULL);
    pn_sock_close(&cli);
  }
  return NULL;
}

static int test_rpc(void) {
  pn_rpc_registry_t reg;
  pn_rpc_registry_init(&reg, 65536);
  CHECK(pn_rpc_register(&reg, "add", rpc_add, NULL) == PN_OK);

  pn_sock_t srv = PN_INVALID_SOCK;
  pn_error_t err;
  CHECK(pn_tcp_listen("127.0.0.1", 0, 4, PN_FAMILY_IPV4, false, &srv, &err) == PN_OK);
  pn_addr_t la;
  pn_sock_local_addr(&srv, &la, NULL);

  rpc_arg_t ra = { srv, &reg };
  pthread_t th;
  pthread_create(&th, NULL, rpc_srv_thread, &ra);

  pn_json_t *params = pn_json_object();
  pn_json_object_set(params, "a", pn_json_int(17));
  pn_json_object_set(params, "b", pn_json_int(25));
  pn_json_t *res = NULL;
  int rcode = 0;
  CHECK(pn_rpc_call_tcp("127.0.0.1", la.pooriat, "add", params, 2000, &res, &rcode, &err) == PN_OK);
  CHECK(res && res->type == PN_JSON_INT && res->as.i == 42);
  pn_json_free(res);
  pn_json_free(params);
  pthread_join(th, NULL);
  pn_sock_close(&srv);
  return 0;
}

static int test_discovery_and_multiplayer(void) {
  pn_error_t err;
  pn_sock_t s1 = PN_INVALID_SOCK, s2 = PN_INVALID_SOCK;
  CHECK(pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &s1, &err) == PN_OK);
  CHECK(pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &s2, &err) == PN_OK);
  pn_addr_t a2;
  pn_sock_local_addr(&s2, &a2, NULL);

  pn_service_record_t rec;
  memset(&rec, 0, sizeof(rec));
  pn_strlcpy(rec.service_type, "_pooria-game._udp", sizeof(rec.service_type));
  pn_strlcpy(rec.instance_name, "LocalArena", sizeof(rec.instance_name));
  rec.pooriat = 48000;
  rec.ttl_ms = 5000;

  CHECK(pn_discovery_announce(&s1, &a2, &rec, &err) == PN_OK);
  pn_discovery_cache_t cache;
  pn_discovery_cache_init(&cache);
  CHECK(pn_discovery_listen_once(&s2, 1000, &cache, NULL, &err) == PN_OK);
  pn_service_record_t found[4];
  CHECK(pn_discovery_cache_find(&cache, "_pooria-game._udp", found, 4) == 1);
  CHECK(found[0].pooriat == 48000);
  pn_sock_close(&s1); pn_sock_close(&s2);

  /* Multiplayer wrap-around sequence + link tracker + room */
  CHECK(pn_mp_seq_greater(1, 0));
  CHECK(pn_mp_seq_greater(0, 65535));
  CHECK(!pn_mp_seq_greater(65535, 0));

  pn_mp_link_t link;
  pn_mp_link_init(&link);
  CHECK(pn_mp_link_on_recv(&link, 1, 0, 0) == true);
  CHECK(pn_mp_link_on_recv(&link, 1, 0, 0) == false); /* duplicate */
  CHECK(pn_mp_link_on_recv(&link, 3, 0, 0) == true);  /* skip 2 */
  CHECK(link.packets_lost_est == 1);
  CHECK(pn_mp_link_on_recv(&link, 2, 0, 0) == true);  /* out-of-order recovery */
  CHECK(link.packets_lost_est == 0);
  return 0;
}

typedef struct {
  pn_sock_t srv;
  const char *dest_dir;
  pn_status_t st;
} ft_arg_t;

static void *ft_recv_thread(void *arg) {
  ft_arg_t *fa = (ft_arg_t *)arg;
  pn_sock_t cli = PN_INVALID_SOCK;
  if (pn_tcp_accept(&fa->srv, 3000, NULL, &cli, NULL, NULL) == PN_OK) {
    char saved[512];
    pn_ft_result_t res;
    fa->st = pn_ft_recv_file(cli.fd, NULL, fa->dest_dir, 4 * 1024 * 1024,
                             3000, NULL, NULL, NULL, saved, sizeof(saved), &res, NULL);
    pn_sock_close(&cli);
  }
  return NULL;
}

static int test_filetransfer(void) {
  pn_error_t err;
  /* Traversal rejection */
  CHECK(pn_ft_validate_name("../etc/passwd", &err) == PN_ERR_PATH);
  CHECK(pn_ft_validate_name("/abs/path", &err) == PN_ERR_PATH);
  CHECK(pn_ft_validate_name("a/b", &err) == PN_ERR_PATH);
  CHECK(pn_ft_validate_name("valid_file-1.bin", &err) == PN_OK);

  const char *src = "tests/tmp/ft_src.bin";
  const char *dst_dir = "tests/tmp/ft_dst";
  mkdir("tests/tmp", 0700);
  mkdir(dst_dir, 0700);
  FILE *fp = fopen(src, "wb");
  if (!fp) return 1;
  for (int i = 0; i < 2000; i++) fprintf(fp, "data-line-%05d\n", i);
  fclose(fp);

  pn_sock_t srv = PN_INVALID_SOCK;
  CHECK(pn_tcp_listen("127.0.0.1", 0, 4, PN_FAMILY_IPV4, false, &srv, &err) == PN_OK);
  pn_addr_t la;
  pn_sock_local_addr(&srv, &la, NULL);
  ft_arg_t fa = { srv, dst_dir, PN_ERR_IO };
  pthread_t th;
  pthread_create(&th, NULL, ft_recv_thread, &fa);

  pn_sock_t cli = PN_INVALID_SOCK;
  CHECK(pn_tcp_connect("127.0.0.1", la.pooriat, PN_FAMILY_IPV4, 2000, NULL, &cli, NULL, NULL, NULL, &err) == PN_OK);
  pn_ft_result_t sres;
  CHECK(pn_ft_send_file(cli.fd, NULL, src, "received.bin", 4 * 1024 * 1024, 0,
                        3000, NULL, NULL, NULL, &sres, &err) == PN_OK);
  CHECK(sres.integrity_ok);
  pn_sock_close(&cli);
  pthread_join(th, NULL);
  CHECK(fa.st == PN_OK);
  pn_sock_close(&srv);
  return 0;
}

int main(void) {
  if (test_http_and_https(getenv("PN_TEST_CA"), getenv("PN_TEST_CERT"), getenv("PN_TEST_KEY")) != 0) return 1;
  if (test_websocket() != 0) return 1;
  if (test_rpc() != 0) return 1;
  if (test_discovery_and_multiplayer() != 0) return 1;
  if (test_filetransfer() != 0) return 1;
  printf("test_proto: PASS (%d assertions)\n", g_pass);
  return 0;
}
