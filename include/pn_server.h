#ifndef POORIA_NET_SERVER_H
#define POORIA_NET_SERVER_H

#include "pn_types.h"
#include "pn_socket.h"
#include "pn_tls.h"
#include "pn_ratelimit.h"
#include "pn_diag.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Generic client-server framed message server (PNET frames over TCP or TLS).
 * Used by the chat example, RPC services, and custom POORIA client-server apps.
 */

typedef struct pn_msg_server pn_msg_server_t;

typedef struct {
  uint32_t session_id;
  char client_ip[64];
  int fd;
  pn_tls_conn_t *tls;
} pn_msg_session_t;

typedef void (*pn_msg_cb)(pn_msg_server_t *srv, pn_msg_session_t *sess,
                          uint8_t msg_type, const uint8_t *payload, size_t len,
                          void *userdata);
typedef void (*pn_sess_cb)(pn_msg_server_t *srv, pn_msg_session_t *sess,
                           void *userdata);

typedef struct {
  const char *host;
  uint16_t port;
  int backlog;
  uint32_t max_conns;
  uint32_t max_per_ip;
  size_t max_msg_bytes;
  int32_t read_timeout_ms;
  const char *cert_file;
  const char *key_file;
  pn_msg_cb on_message;
  pn_sess_cb on_connect;
  pn_sess_cb on_disconnect;
  void *userdata;
  pn_diag_t *diag;
} pn_msg_server_cfg_t;

pn_status_t pn_msg_server_create(const pn_msg_server_cfg_t *cfg,
                                 pn_msg_server_t **out, pn_error_t *err);
uint16_t pn_msg_server_port(const pn_msg_server_t *srv);
pn_status_t pn_msg_server_start(pn_msg_server_t *srv, pn_error_t *err);
void pn_msg_server_stop(pn_msg_server_t *srv);
void pn_msg_server_destroy(pn_msg_server_t *srv);

pn_status_t pn_msg_send(int fd, pn_tls_conn_t *tls, uint8_t msg_type,
                        const uint8_t *payload, size_t len, size_t max_msg_bytes,
                        int32_t timeout_ms, pn_error_t *err);
pn_status_t pn_msg_recv(int fd, pn_tls_conn_t *tls, uint8_t *out_type,
                        pn_buf_t *out_payload, size_t max_msg_bytes,
                        int32_t timeout_ms, const pn_cancel_t *cancel,
                        pn_error_t *err);
pn_status_t pn_msg_server_broadcast(pn_msg_server_t *srv, uint8_t msg_type,
                                    const uint8_t *payload, size_t len,
                                    uint32_t exclude_session_id);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_SERVER_H */
