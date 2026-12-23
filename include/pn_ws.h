#ifndef POORIA_NET_WS_H
#define POORIA_NET_WS_H

#include "pn_types.h"
#include "pn_buffer.h"
#include "pn_socket.h"
#include "pn_tls.h"
#include "pn_http.h"

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 6455 WebSocket & WSS client/server.
 * Handshake SHA-1 + Base64 + masking key CSPRNG use OpenSSL libcrypto.
 */

typedef enum {
  PN_WS_OP_CONT   = 0x0,
  PN_WS_OP_TEXT   = 0x1,
  PN_WS_OP_BINARY = 0x2,
  PN_WS_OP_CLOSE  = 0x8,
  PN_WS_OP_PING   = 0x9,
  PN_WS_OP_PONG   = 0xA
} pn_ws_opcode_t;

typedef struct {
  pn_sock_t sock;
  pn_tls_conn_t *tls;
  bool is_client;
  bool closed;
  size_t max_frame_bytes;
  size_t max_msg_bytes;
  uint16_t close_code;
} pn_ws_conn_t;

typedef struct {
  const char *ca_file;
  bool insecure_skip_verify;
  int32_t timeout_ms;
  size_t max_frame_bytes;
  size_t max_msg_bytes;
  const pn_cancel_t *cancel;
} pn_ws_opts_t;

void pn_ws_opts_default(pn_ws_opts_t *opts);

/* Client handshake (supports ws:// and wss://). */
pn_status_t pn_ws_connect(const char *url, const pn_ws_opts_t *opts,
                          pn_ws_conn_t **out, pn_error_t *err);

/* Server upgrade on an accepted TCP/TLS socket. Reads HTTP Upgrade request, verifies RFC 6455 headers, sends 101. */
pn_status_t pn_ws_accept(pn_sock_t sock, pn_tls_conn_t *tls,
                         const pn_ws_opts_t *opts,
                         char *out_path, size_t path_sz,
                         pn_ws_conn_t **out, pn_error_t *err);

pn_status_t pn_ws_send_text(pn_ws_conn_t *ws, const char *text, size_t len,
                            int32_t timeout_ms, pn_error_t *err);
pn_status_t pn_ws_send_binary(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                              int32_t timeout_ms, pn_error_t *err);
pn_status_t pn_ws_send_ping(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                            int32_t timeout_ms, pn_error_t *err);
pn_status_t pn_ws_send_pong(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                            int32_t timeout_ms, pn_error_t *err);
pn_status_t pn_ws_send_close(pn_ws_conn_t *ws, uint16_t code, const char *reason,
                             int32_t timeout_ms);

/* Receives a complete message (handles fragmentation, auto-responds to PING with PONG).
 * Validates UTF-8 on TEXT frames and enforces max_msg_bytes. */
pn_status_t pn_ws_recv(pn_ws_conn_t *ws, pn_ws_opcode_t *out_op, pn_buf_t *out_payload,
                       int32_t timeout_ms, const pn_cancel_t *cancel, pn_error_t *err);

void pn_ws_close(pn_ws_conn_t *ws);

/* Pure frame helpers (exposed for testing & benchmarking). */
pn_status_t pn_ws_compute_accept(const char *client_key, char out_accept[32]);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_WS_H */
