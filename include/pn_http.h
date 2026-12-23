#ifndef POORIA_NET_HTTP_H
#define POORIA_NET_HTTP_H

#include "pn_types.h"
#include "pn_buffer.h"
#include "pn_socket.h"
#include "pn_tls.h"
#include "pn_pool.h"
#include "pn_ratelimit.h"
#include "pn_diag.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  char scheme[16];     /* http, https, ws, wss */
  char host[PN_MAX_HOST_LEN + 1];
  uint16_t port;
  char path[2048];     /* includes leading '/' */
  char query[1024];    /* without leading '?' */
  bool is_tls;
} pn_url_t;

pn_status_t pn_url_parse(const char *url, pn_url_t *out, pn_error_t *err);

typedef struct {
  char *name;
  char *value;
} pn_http_header_t;

typedef struct {
  pn_http_header_t items[PN_MAX_HTTP_HEADERS];
  size_t count;
} pn_http_headers_t;

void pn_http_headers_init(pn_http_headers_t *h);
void pn_http_headers_free(pn_http_headers_t *h);
pn_status_t pn_http_headers_set(pn_http_headers_t *h, const char *name, const char *value, pn_error_t *err);
pn_status_t pn_http_headers_add(pn_http_headers_t *h, const char *name, const char *value, pn_error_t *err);
const char *pn_http_headers_get(const pn_http_headers_t *h, const char *name);

/* HTTP Client */
typedef struct {
  pn_pool_t *pool;          /* optional; NULL disables pooling */
  pn_tls_ctx_t *tls_ctx;    /* optional; created lazily with secure defaults if NULL */
  pn_diag_t *diag;          /* optional diagnostics collector */
  const char *ca_file;
  bool insecure_skip_verify;/* explicit opt-in ONLY */
  int32_t timeout_ms;
  size_t max_body_bytes;
  uint32_t max_redirects;
  const pn_cancel_t *cancel;
  const char *user_agent;
} pn_http_client_opts_t;

typedef struct {
  const char *method;
  const char *url;
  const pn_http_headers_t *headers;
  const uint8_t *body;
  size_t body_len;
  /* Optional streaming callback: called per body chunk instead of buffering. */
  pn_status_t (*on_chunk)(const uint8_t *data, size_t len, void *userdata);
  void *userdata;
} pn_http_req_t;

typedef struct {
  int status;
  char reason[64];
  pn_http_headers_t headers;
  pn_buf_t body;
  /* Breakdown diagnostics */
  uint64_t dns_us;
  uint64_t connect_us;
  uint64_t tls_us;
  uint64_t total_us;
  bool reused_conn;
  char tls_version[32];
  char tls_cipher[64];
} pn_http_resp_t;

void pn_http_client_opts_default(pn_http_client_opts_t *opts);
void pn_http_resp_init(pn_http_resp_t *r);
void pn_http_resp_free(pn_http_resp_t *r);

pn_status_t pn_http_do(const pn_http_client_opts_t *opts, const pn_http_req_t *req,
                       pn_http_resp_t *resp, pn_error_t *err);
pn_status_t pn_http_get(const char *url, const pn_http_client_opts_t *opts,
                        pn_http_resp_t *resp, pn_error_t *err);
pn_status_t pn_http_post_json(const char *url, const char *json_body,
                              const pn_http_client_opts_t *opts,
                              pn_http_resp_t *resp, pn_error_t *err);

/* Query-string helper (returns pointer into dst or NULL). */
pn_status_t pn_http_query_get(const char *query, const char *key,
                              char *dst, size_t dstsz);

/* HTTP Server with routing, path params, middleware, TLS, keep-alive, rate limiting. */
#define PN_MAX_ROUTE_PARAMS 8
#define PN_MAX_ROUTES       64

typedef struct {
  char name[32];
  char value[128];
} pn_route_param_t;

typedef struct {
  char method[16];
  char path[2048];
  char query[1024];
  char client_ip[64];
  pn_http_headers_t headers;
  pn_buf_t body;
  pn_route_param_t params[PN_MAX_ROUTE_PARAMS];
  size_t param_count;
  bool keep_alive;
  bool is_tls;
} pn_http_server_req_t;

typedef struct {
  int status;
  char reason[64];
  pn_http_headers_t headers;
  pn_buf_t body;
  bool security_headers; /* adds X-Content-Type-Options, X-Frame-Options, etc. */
} pn_http_server_resp_t;

const char *pn_http_req_param(const pn_http_server_req_t *req, const char *name);
pn_status_t pn_http_resp_set_text(pn_http_server_resp_t *resp, int status, const char *text);
pn_status_t pn_http_resp_set_json(pn_http_server_resp_t *resp, int status, const char *json);
pn_status_t pn_http_resp_set_bytes(pn_http_server_resp_t *resp, int status,
                                   const char *content_type, const uint8_t *data, size_t len);

typedef void (*pn_http_handler_cb)(const pn_http_server_req_t *req,
                                   pn_http_server_resp_t *resp,
                                   void *userdata);
/* Middleware returns true to continue to handler, false to short-circuit with resp. */
typedef bool (*pn_http_middleware_cb)(const pn_http_server_req_t *req,
                                      pn_http_server_resp_t *resp,
                                      void *userdata);

typedef struct {
  char method[16];
  char pattern[256];
  pn_http_handler_cb handler;
  void *userdata;
} pn_http_route_t;

typedef struct {
  const char *host;          /* NULL or "127.0.0.1" recommended default */
  uint16_t port;             /* 0 = ephemeral */
  pn_family_t family;
  bool dual_stack;
  int backlog;
  int32_t read_timeout_ms;
  size_t max_header_bytes;
  size_t max_body_bytes;
  uint32_t max_conns;
  uint32_t max_per_ip;
  uint32_t rate_limit_per_min; /* 0 = disabled */
  const char *cert_file;     /* optional HTTPS */
  const char *key_file;      /* optional HTTPS */
  pn_diag_t *diag;
} pn_http_server_cfg_t;

typedef struct pn_http_server pn_http_server_t;

void pn_http_server_cfg_default(pn_http_server_cfg_t *cfg);
pn_status_t pn_http_server_create(const pn_http_server_cfg_t *cfg,
                                  pn_http_server_t **out, pn_error_t *err);
pn_status_t pn_http_server_route(pn_http_server_t *srv, const char *method,
                                 const char *pattern, pn_http_handler_cb handler,
                                 void *userdata);
pn_status_t pn_http_server_use(pn_http_server_t *srv, pn_http_middleware_cb mw,
                               void *userdata);
uint16_t pn_http_server_port(const pn_http_server_t *srv);
pn_status_t pn_http_server_start(pn_http_server_t *srv, pn_error_t *err);
void pn_http_server_stop(pn_http_server_t *srv);
void pn_http_server_destroy(pn_http_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_HTTP_H */
