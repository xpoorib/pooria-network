#include "pn_rpc.h"
#include "pn_binary.h"
#include "pn_server.h"
#include "pn_socket.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PN_RPC_FRAME_TYPE 0x10u

void pn_rpc_registry_init(pn_rpc_registry_t *reg, size_t max_msg_bytes) {
  if (!reg) return;
  memset(reg, 0, sizeof(*reg));
  reg->max_msg_bytes = max_msg_bytes > 0 ? max_msg_bytes : PN_MAX_RPC_MSG_BYTES;
}

pn_status_t pn_rpc_register(pn_rpc_registry_t *reg, const char *method,
                            pn_rpc_handler_cb handler, void *userdata) {
  if (!reg || !method || !*method || !handler) return PN_ERR_INVALID_ARG;
  for (size_t i = 0; i < reg->count; i++) {
    if (strcmp(reg->methods[i].name, method) == 0) {
      reg->methods[i].handler = handler;
      reg->methods[i].userdata = userdata;
      return PN_OK;
    }
  }
  if (reg->count >= PN_RPC_MAX_METHODS) return PN_ERR_FULL;
  pn_strlcpy(reg->methods[reg->count].name, method, sizeof(reg->methods[0].name));
  reg->methods[reg->count].handler = handler;
  reg->methods[reg->count].userdata = userdata;
  reg->count++;
  return PN_OK;
}

static void write_rpc_error(pn_buf_t *out, const pn_json_t *id, int code, const char *msg) {
  pn_buf_clear(out);
  pn_buf_appendf(out, "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":%d,\"message\":", code);
  pn_json_append_escaped_str(out, msg ? msg : "error", msg ? strlen(msg) : 5);
  pn_buf_append_str(out, "},\"id\":");
  if (!id || id->type == PN_JSON_NULL) pn_buf_append_str(out, "null");
  else pn_json_stringify(id, out, false, NULL);
  pn_buf_append_byte(out, '}');
}

pn_status_t pn_rpc_dispatch_json(const pn_rpc_registry_t *reg,
                                 const char *req_json, size_t req_len,
                                 pn_buf_t *out_resp, pn_error_t *err) {
  pn_err_clear(err);
  if (!reg || !req_json || !out_resp) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid RPC dispatch args");
  pn_buf_clear(out_resp);
  if (req_len > reg->max_msg_bytes) {
    write_rpc_error(out_resp, NULL, PN_RPC_INVALID_REQUEST, "RPC message exceeds limit");
    return PN_ERR_LIMIT_EXCEEDED;
  }

  pn_json_t *req = NULL;
  pn_error_t perr;
  if (pn_json_parse(req_json, req_len, PN_MAX_JSON_DEPTH, &req, &perr) != PN_OK) {
    write_rpc_error(out_resp, NULL, PN_RPC_PARSE_ERROR, perr.message);
    return PN_OK;
  }
  if (req->type != PN_JSON_OBJECT) {
    pn_json_free(req);
    write_rpc_error(out_resp, NULL, PN_RPC_INVALID_REQUEST, "request must be an object");
    return PN_OK;
  }

  const char *ver = pn_json_get_str(req, "jsonrpc", NULL);
  const char *method = pn_json_get_str(req, "method", NULL);
  pn_json_t *id = pn_json_get(req, "id");
  pn_json_t *params = pn_json_get(req, "params");

  if (!ver || strcmp(ver, "2.0") != 0 || !method || !*method) {
    write_rpc_error(out_resp, id, PN_RPC_INVALID_REQUEST, "invalid jsonrpc version or method");
    pn_json_free(req);
    return PN_OK;
  }

  const pn_rpc_method_t *found = NULL;
  for (size_t i = 0; i < reg->count; i++) {
    if (strcmp(reg->methods[i].name, method) == 0) {
      found = &reg->methods[i];
      break;
    }
  }
  if (!found) {
    if (id) write_rpc_error(out_resp, id, PN_RPC_METHOD_NOT_FOUND, "method not found");
    pn_json_free(req);
    return PN_OK;
  }

  pn_json_t *result = NULL;
  int err_code = 0;
  char err_msg[256] = {0};
  pn_status_t st = found->handler(params, &result, &err_code, err_msg, sizeof(err_msg), found->userdata);

  if (id) {
    if (st != PN_OK || err_code != 0) {
      write_rpc_error(out_resp, id, err_code != 0 ? err_code : PN_RPC_INTERNAL_ERROR,
                      err_msg[0] ? err_msg : pn_status_str(st));
    } else {
      pn_buf_append_str(out_resp, "{\"jsonrpc\":\"2.0\",\"result\":");
      if (result) pn_json_stringify(result, out_resp, false, NULL);
      else pn_buf_append_str(out_resp, "null");
      pn_buf_append_str(out_resp, ",\"id\":");
      pn_json_stringify(id, out_resp, false, NULL);
      pn_buf_append_byte(out_resp, '}');
    }
  }
  pn_json_free(result);
  pn_json_free(req);
  return PN_OK;
}

pn_status_t pn_rpc_build_request(int64_t id, const char *method,
                                 const pn_json_t *params, pn_buf_t *out,
                                 pn_error_t *err) {
  pn_err_clear(err);
  if (!method || !*method || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid RPC build args");
  pn_buf_clear(out);
  pn_buf_append_str(out, "{\"jsonrpc\":\"2.0\",\"method\":");
  pn_json_append_escaped_str(out, method, strlen(method));
  if (params) {
    pn_buf_append_str(out, ",\"params\":");
    pn_status_t st = pn_json_stringify(params, out, false, err);
    if (st != PN_OK) return st;
  }
  pn_buf_appendf(out, ",\"id\":%lld}", (long long)id);
  return PN_OK;
}

pn_status_t pn_rpc_call_tcp(const char *host, uint16_t port,
                            const char *method, const pn_json_t *params,
                            int32_t timeout_ms, pn_json_t **out_result,
                            int *out_rpc_err_code, pn_error_t *err) {
  pn_err_clear(err);
  if (out_result) *out_result = NULL;
  if (out_rpc_err_code) *out_rpc_err_code = 0;

  pn_buf_t req;
  pn_buf_init(&req, PN_MAX_RPC_MSG_BYTES);
  pn_status_t st = pn_rpc_build_request(1, method, params, &req, err);
  if (st != PN_OK) { pn_buf_free(&req); return st; }

  pn_sock_t sock = PN_INVALID_SOCK;
  st = pn_tcp_connect(host, port, PN_FAMILY_ANY, timeout_ms, NULL, &sock, NULL, NULL, NULL, err);
  if (st != PN_OK) { pn_buf_free(&req); return st; }

  st = pn_msg_send(sock.fd, NULL, PN_RPC_FRAME_TYPE, req.data, req.len,
                   PN_MAX_RPC_MSG_BYTES, timeout_ms, err);
  pn_buf_free(&req);
  if (st != PN_OK) { pn_sock_close(&sock); return st; }

  uint8_t mtype = 0;
  pn_buf_t resp;
  pn_buf_init(&resp, PN_MAX_RPC_MSG_BYTES);
  st = pn_msg_recv(sock.fd, NULL, &mtype, &resp, PN_MAX_RPC_MSG_BYTES, timeout_ms, NULL, err);
  pn_sock_close(&sock);
  if (st != PN_OK) { pn_buf_free(&resp); return st; }

  pn_json_t *obj = NULL;
  st = pn_json_parse((const char *)resp.data, resp.len, PN_MAX_JSON_DEPTH, &obj, err);
  pn_buf_free(&resp);
  if (st != PN_OK) return st;

  pn_json_t *eobj = pn_json_get(obj, "error");
  if (eobj && eobj->type == PN_JSON_OBJECT) {
    int code = (int)pn_json_get_int(eobj, "code", PN_RPC_INTERNAL_ERROR);
    const char *msg = pn_json_get_str(eobj, "message", "RPC error");
    if (out_rpc_err_code) *out_rpc_err_code = code;
    pn_err_set(err, PN_ERR_RPC, "RPC error %d: %s", code, msg);
    pn_json_free(obj);
    return PN_ERR_RPC;
  }

  pn_json_t *res = pn_json_get(obj, "result");
  if (out_result && res) {
    /* Re-serialize & clone cleanly via stringify/parse to avoid dangling parent */
    pn_buf_t tmp;
    pn_buf_init(&tmp, PN_MAX_RPC_MSG_BYTES);
    pn_json_stringify(res, &tmp, false, NULL);
    pn_json_parse((const char *)tmp.data, tmp.len, PN_MAX_JSON_DEPTH, out_result, NULL);
    pn_buf_free(&tmp);
  }
  pn_json_free(obj);
  return PN_OK;
}

pn_status_t pn_rpc_serve_fd(const pn_rpc_registry_t *reg, int fd,
                            int32_t timeout_ms, pn_error_t *err) {
  pn_err_clear(err);
  if (!reg || fd < 0) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid RPC serve args");

  pn_buf_t req, resp;
  pn_buf_init(&req, reg->max_msg_bytes);
  pn_buf_init(&resp, reg->max_msg_bytes);

  for (;;) {
    uint8_t mtype = 0;
    pn_status_t st = pn_msg_recv(fd, NULL, &mtype, &req, reg->max_msg_bytes, timeout_ms, NULL, err);
    if (st == PN_ERR_CLOSED) { st = PN_OK; break; }
    if (st != PN_OK) break;
    if (mtype != PN_RPC_FRAME_TYPE) continue;

    st = pn_rpc_dispatch_json(reg, (const char *)req.data, req.len, &resp, err);
    if (st == PN_OK && resp.len > 0) {
      st = pn_msg_send(fd, NULL, PN_RPC_FRAME_TYPE, resp.data, resp.len,
                       reg->max_msg_bytes, timeout_ms, err);
      if (st != PN_OK) break;
    }
  }
  pn_buf_free(&req);
  pn_buf_free(&resp);
  return PN_OK;
}
