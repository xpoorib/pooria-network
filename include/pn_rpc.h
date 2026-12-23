#ifndef POORIA_NET_RPC_H
#define POORIA_NET_RPC_H

#include "pn_types.h"
#include "pn_buffer.h"
#include "pn_json.h"

#ifdef __cplusplus
extern "C" {
#endif

/* JSON-RPC 2.0 & compact binary-framed RPC interfaces.
 * Transport-agnostic core + framed TCP/TLS helper.
 */

#define PN_RPC_PARSE_ERROR      (-32700)
#define PN_RPC_INVALID_REQUEST  (-32600)
#define PN_RPC_METHOD_NOT_FOUND (-32601)
#define PN_RPC_INVALID_PARAMS   (-32602)
#define PN_RPC_INTERNAL_ERROR   (-32603)

#define PN_RPC_MAX_METHODS 64

typedef pn_status_t (*pn_rpc_handler_cb)(const pn_json_t *params,
                                         pn_json_t **out_result,
                                         int *out_err_code,
                                         char *out_err_msg,
                                         size_t err_msg_sz,
                                         void *userdata);

typedef struct {
  char name[64];
  pn_rpc_handler_cb handler;
  void *userdata;
} pn_rpc_method_t;

typedef struct {
  pn_rpc_method_t methods[PN_RPC_MAX_METHODS];
  size_t count;
  size_t max_msg_bytes;
} pn_rpc_registry_t;

void pn_rpc_registry_init(pn_rpc_registry_t *reg, size_t max_msg_bytes);
pn_status_t pn_rpc_register(pn_rpc_registry_t *reg, const char *method,
                            pn_rpc_handler_cb handler, void *userdata);

/* Dispatch a single JSON-RPC 2.0 request text.
 * If the request is a notification (no id), out_resp remains empty (len == 0). */
pn_status_t pn_rpc_dispatch_json(const pn_rpc_registry_t *reg,
                                 const char *req_json, size_t req_len,
                                 pn_buf_t *out_resp, pn_error_t *err);

/* Build a JSON-RPC 2.0 request payload. `params` may be NULL. */
pn_status_t pn_rpc_build_request(int64_t id, const char *method,
                                 const pn_json_t *params, pn_buf_t *out,
                                 pn_error_t *err);

/* Binary-framed RPC over TCP: [PNET frame] carrying JSON-RPC 2.0 or raw binary payload. */
pn_status_t pn_rpc_call_tcp(const char *host, uint16_t port,
                            const char *method, const pn_json_t *params,
                            int32_t timeout_ms, pn_json_t **out_result,
                            int *out_rpc_err_code, pn_error_t *err);

/* Serve one RPC connection (loop of PNET-framed JSON-RPC calls until EOF/error). */
pn_status_t pn_rpc_serve_fd(const pn_rpc_registry_t *reg, int fd,
                            int32_t timeout_ms, pn_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_RPC_H */
