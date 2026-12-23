/* POORIA Network example: HTTP/HTTPS client with pooling, streaming & diagnostics. */
#include "pooria_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hello_handler(const pn_http_server_req_t *req, pn_http_server_resp_t *resp, void *ud) {
  (void)ud;
  const char *name = pn_http_req_param(req, "name");
  char body[256];
  snprintf(body, sizeof(body), "{\"greeting\":\"Hello, %s!\"}", name ? name : "POORIA");
  pn_http_resp_set_json(resp, 200, body);
}

static void echo_handler(const pn_http_server_req_t *req, pn_http_server_resp_t *resp, void *ud) {
  (void)ud;
  pn_http_resp_set_bytes(resp, 200, "application/json", req->body.data, req->body.len);
}

int main(int argc, char **argv) {
  const char *target_url = (argc >= 2) ? argv[1] : NULL;
  pn_http_server_t *srv = NULL;
  pn_error_t err;
  char local_url[128];

  if (!target_url) {
    /* Zero-infrastructure self-contained demo: start a local loopback server. */
    pn_http_server_cfg_t scfg;
    pn_http_server_cfg_default(&scfg);
    if (pn_http_server_create(&scfg, &srv, &err) != PN_OK) {
      fprintf(stderr, "server create failed: %s\n", err.message);
      return 1;
    }
    pn_http_server_route(srv, "GET", "/hello/:name", hello_handler, NULL);
    pn_http_server_route(srv, "POST", "/echo", echo_handler, NULL);
    if (pn_http_server_start(srv, &err) != PN_OK) {
      fprintf(stderr, "server start failed: %s\n", err.message);
      pn_http_server_destroy(srv);
      return 1;
    }
    snprintf(local_url, sizeof(local_url), "http://127.0.0.1:%u/hello/world", pn_http_server_port(srv));
    target_url = local_url;
  }

  pn_pool_t pool;
  pn_pool_init(&pool, 8, 4, 30000, 100);
  pn_diag_t diag;
  pn_diag_init(&diag);

  pn_http_client_opts_t opts;
  pn_http_client_opts_default(&opts);
  opts.pool = &pool;
  opts.diag = &diag;

  for (int i = 0; i < 3; i++) {
    pn_http_resp_t resp;
    pn_http_resp_init(&resp);
    if (pn_http_get(target_url, &opts, &resp, &err) != PN_OK) {
      fprintf(stderr, "GET failed: %s\n", err.message);
      pn_http_resp_free(&resp);
      break;
    }
    printf("Request %d: HTTP %d reused=%s body=%s\n",
           i + 1, resp.status, resp.reused_conn ? "yes" : "no",
           resp.body.data ? (const char *)resp.body.data : "");
    pn_http_resp_free(&resp);
  }

  if (srv) {
    char post_url[128];
    snprintf(post_url, sizeof(post_url), "http://127.0.0.1:%u/echo", pn_http_server_port(srv));
    pn_http_resp_t resp;
    pn_http_resp_init(&resp);
    if (pn_http_post_json(post_url, "{\"framework\":\"pooria-network\"}", &opts, &resp, &err) == PN_OK) {
      printf("POST echo: HTTP %d reused=%s body=%s\n",
             resp.status, resp.reused_conn ? "yes" : "no",
             resp.body.data ? (const char *)resp.body.data : "");
    }
    pn_http_resp_free(&resp);
  }

  uint64_t hits = 0, misses = 0, evicts = 0;
  pn_pool_stats(&pool, &hits, &misses, &evicts);
  pn_buf_t report;
  pn_buf_init(&report, 4096);
  pn_diag_report_json(&diag, &report);
  printf("Pool stats: hits=%llu misses=%llu evictions=%llu\n",
         (unsigned long long)hits, (unsigned long long)misses, (unsigned long long)evicts);
  printf("Diagnostics: %s\n", report.data ? (const char *)report.data : "{}");
  pn_buf_free(&report);

  pn_diag_destroy(&diag);
  pn_pool_destroy(&pool);
  pn_http_server_destroy(srv);
  return 0;
}
