#include "pn_server.h"
#include "pn_binary.h"
#include "pn_time.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct sess_node {
  pn_msg_session_t sess;
  pthread_mutex_t write_mu;
  struct sess_node *next;
} sess_node_t;

struct pn_msg_server {
  pn_msg_server_cfg_t cfg;
  pn_sock_t listen_sock;
  pn_tls_ctx_t *tls_ctx;
  pn_resource_guard_t guard;
  pn_cancel_t cancel;
  int wake_fds[2];
  pthread_t accept_thread;
  pthread_mutex_t sess_mu;
  sess_node_t *sessions;
  uint32_t next_id;
  uint16_t bound_port;
  bool started;
};

static pn_status_t fd_write_all(int fd, pn_tls_conn_t *tls, const uint8_t *data, size_t len,
                                int32_t timeout_ms, pn_error_t *err) {
  size_t sent = 0;
  if (tls) return pn_tls_write_all(tls, data, len, timeout_ms, NULL, &sent, err);
  pn_sock_t s = { fd, AF_UNSPEC, SOCK_STREAM, false };
  return pn_tcp_send_all(&s, data, len, timeout_ms, NULL, &sent, err);
}

static pn_status_t fd_read_exact(int fd, pn_tls_conn_t *tls, uint8_t *buf, size_t len,
                                 uint64_t deadline, const pn_cancel_t *cancel,
                                 pn_error_t *err) {
  size_t done = 0;
  while (done < len) {
    size_t got = 0;
    int32_t rem = pn_deadline_remaining_ms(deadline);
    pn_sock_t s = { fd, AF_UNSPEC, SOCK_STREAM, false };
    pn_status_t st = tls
      ? pn_tls_read(tls, buf + done, len - done, rem, cancel, &got, err)
      : pn_tcp_recv_some(&s, buf + done, len - done, rem, cancel, &got, err);
    if (st == PN_ERR_WOULDBLOCK) continue;
    if (st != PN_OK) return st;
    if (got == 0) return pn_err_set(err, PN_ERR_CLOSED, "peer closed");
    done += got;
  }
  return PN_OK;
}

pn_status_t pn_msg_send(int fd, pn_tls_conn_t *tls, uint8_t msg_type,
                        const uint8_t *payload, size_t len, size_t max_msg_bytes,
                        int32_t timeout_ms, pn_error_t *err) {
  pn_buf_t frame;
  pn_buf_init(&frame, (max_msg_bytes ? max_msg_bytes : PN_MAX_RPC_MSG_BYTES) + PN_BIN_OVERHEAD);
  pn_status_t st = pn_bin_frame_encode(msg_type, 0, payload, len, max_msg_bytes, &frame, err);
  if (st == PN_OK) {
    st = fd_write_all(fd, tls, frame.data, frame.len, timeout_ms, err);
  }
  pn_buf_free(&frame);
  return st;
}

pn_status_t pn_msg_recv(int fd, pn_tls_conn_t *tls, uint8_t *out_type,
                        pn_buf_t *out_payload, size_t max_msg_bytes,
                        int32_t timeout_ms, const pn_cancel_t *cancel,
                        pn_error_t *err) {
  pn_err_clear(err);
  if (fd < 0 || !out_payload) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid msg_recv args");
  if (max_msg_bytes == 0) max_msg_bytes = PN_MAX_RPC_MSG_BYTES;
  uint64_t deadline = pn_deadline_after(timeout_ms);

  uint8_t hdr[PN_BIN_HEADER_LEN];
  pn_status_t st = fd_read_exact(fd, tls, hdr, sizeof(hdr), deadline, cancel, err);
  if (st != PN_OK) return st;

  if (hdr[0] != PN_BIN_MAGIC_0 || hdr[1] != PN_BIN_MAGIC_1 ||
      hdr[2] != PN_BIN_MAGIC_2 || hdr[3] != PN_BIN_MAGIC_3 || hdr[4] != PN_BIN_VERSION) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "invalid PNET frame header");
  }
  uint32_t plen = ((uint32_t)hdr[8] << 24) | ((uint32_t)hdr[9] << 16) |
                  ((uint32_t)hdr[10] << 8) | hdr[11];
  if ((size_t)plen > max_msg_bytes) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "frame payload %u exceeds limit %zu", plen, max_msg_bytes);
  }

  pn_buf_clear(out_payload);
  if (plen > 0) {
    st = pn_buf_reserve(out_payload, plen);
    if (st != PN_OK) return pn_err_set(err, st, "payload reserve failed");
    st = fd_read_exact(fd, tls, out_payload->data, plen, deadline, cancel, err);
    if (st != PN_OK) return st;
    out_payload->len = plen;
    out_payload->data[plen] = '\0';
  }

  uint8_t trl[PN_BIN_TRAILER_LEN];
  st = fd_read_exact(fd, tls, trl, sizeof(trl), deadline, cancel, err);
  if (st != PN_OK) return st;

  uint32_t crc = pn_crc32_update(0u, hdr, sizeof(hdr));
  if (plen > 0) crc = pn_crc32_update(crc, out_payload->data, plen);
  uint32_t got_crc = ((uint32_t)trl[0] << 24) | ((uint32_t)trl[1] << 16) |
                     ((uint32_t)trl[2] << 8) | trl[3];
  if (crc != got_crc) {
    return pn_err_set(err, PN_ERR_INTEGRITY, "frame CRC-32 mismatch");
  }
  if (out_type) *out_type = hdr[5];
  return PN_OK;
}

typedef struct {
  pn_msg_server_t *srv;
  sess_node_t *node;
} worker_arg_t;

static void *msg_client_thread(void *arg) {
  worker_arg_t *wa = (worker_arg_t *)arg;
  pn_msg_server_t *srv = wa->srv;
  sess_node_t *node = wa->node;
  free(wa);

  pn_error_t err;
  int32_t rto = srv->cfg.read_timeout_ms > 0 ? srv->cfg.read_timeout_ms : 30000;
  if (srv->tls_ctx) {
    if (pn_tls_accept(srv->tls_ctx, node->sess.fd, rto, &srv->cancel, &node->sess.tls, &err) != PN_OK) {
      goto cleanup;
    }
  }

  pthread_mutex_lock(&srv->sess_mu);
  node->next = srv->sessions;
  srv->sessions = node;
  pthread_mutex_unlock(&srv->sess_mu);

  if (srv->cfg.on_connect) srv->cfg.on_connect(srv, &node->sess, srv->cfg.userdata);

  pn_buf_t payload;
  pn_buf_init(&payload, srv->cfg.max_msg_bytes);
  while (!pn_cancel_is_set(&srv->cancel)) {
    uint8_t mtype = 0;
    pn_status_t st = pn_msg_recv(node->sess.fd, node->sess.tls, &mtype, &payload,
                                 srv->cfg.max_msg_bytes, rto, &srv->cancel, &err);
    if (st == PN_ERR_TIMEOUT) continue;
    if (st != PN_OK) break;
    if (srv->cfg.on_message) {
      srv->cfg.on_message(srv, &node->sess, mtype, payload.data, payload.len, srv->cfg.userdata);
    }
  }
  pn_buf_free(&payload);

  if (srv->cfg.on_disconnect) srv->cfg.on_disconnect(srv, &node->sess, srv->cfg.userdata);

  pthread_mutex_lock(&srv->sess_mu);
  sess_node_t **pp = &srv->sessions;
  while (*pp) {
    if (*pp == node) { *pp = node->next; break; }
    pp = &(*pp)->next;
  }
  pthread_mutex_unlock(&srv->sess_mu);

cleanup:
  if (node->sess.tls) pn_tls_close(node->sess.tls);
  pn_sock_t s = { node->sess.fd, AF_UNSPEC, SOCK_STREAM, false };
  pn_sock_close(&s);
  pn_guard_release(&srv->guard, node->sess.client_ip);
  pthread_mutex_destroy(&node->write_mu);
  free(node);
  return NULL;
}

static void *msg_accept_loop(void *arg) {
  pn_msg_server_t *srv = (pn_msg_server_t *)arg;
  while (!pn_cancel_is_set(&srv->cancel)) {
    pn_sock_t client = PN_INVALID_SOCK;
    pn_addr_t peer;
    pn_status_t st = pn_tcp_accept(&srv->listen_sock, 250, &srv->cancel, &client, &peer, NULL);
    if (st == PN_ERR_TIMEOUT || st == PN_ERR_WOULDBLOCK) continue;
    if (st != PN_OK) break;
    if (pn_guard_acquire(&srv->guard, peer.ip) != PN_OK) {
      pn_sock_close(&client);
      continue;
    }
    sess_node_t *node = (sess_node_t *)calloc(1, sizeof(*node));
    if (!node) { pn_sock_close(&client); pn_guard_release(&srv->guard, peer.ip); continue; }
    pthread_mutex_init(&node->write_mu, NULL);
    node->sess.session_id = __sync_add_and_fetch(&srv->next_id, 1);
    pn_strlcpy(node->sess.client_ip, peer.ip, sizeof(node->sess.client_ip));
    node->sess.fd = client.fd;

    worker_arg_t *wa = (worker_arg_t *)malloc(sizeof(*wa));
    if (!wa) { pthread_mutex_destroy(&node->write_mu); free(node); pn_sock_close(&client); pn_guard_release(&srv->guard, peer.ip); continue; }
    wa->srv = srv;
    wa->node = node;
    pthread_t th;
    if (pthread_create(&th, NULL, msg_client_thread, wa) != 0) {
      free(wa); pthread_mutex_destroy(&node->write_mu); free(node); pn_sock_close(&client); pn_guard_release(&srv->guard, peer.ip);
      continue;
    }
    pthread_detach(th);
  }
  return NULL;
}

pn_status_t pn_msg_server_create(const pn_msg_server_cfg_t *cfg,
                                 pn_msg_server_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!cfg || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid msg_server args");
  pn_msg_server_t *s = (pn_msg_server_t *)calloc(1, sizeof(*s));
  if (!s) return PN_ERR_NOMEM;
  s->cfg = *cfg;
  if (s->cfg.max_msg_bytes == 0) s->cfg.max_msg_bytes = PN_MAX_RPC_MSG_BYTES;
  s->listen_sock = PN_INVALID_SOCK;
  s->wake_fds[0] = -1;
  s->wake_fds[1] = -1;
  pthread_mutex_init(&s->sess_mu, NULL);
  pn_cancel_init(&s->cancel);

  pn_status_t st = pn_guard_init(&s->guard, s->cfg.max_conns, s->cfg.max_per_ip, s->cfg.max_msg_bytes);
  if (st != PN_OK) { pthread_mutex_destroy(&s->sess_mu); free(s); return st; }

  if (s->cfg.cert_file && s->cfg.key_file) {
    pn_tls_config_t tcfg;
    pn_tls_config_default_server(&tcfg, s->cfg.cert_file, s->cfg.key_file);
    st = pn_tls_ctx_create(&tcfg, &s->tls_ctx, err);
    if (st != PN_OK) { pn_guard_destroy(&s->guard); pthread_mutex_destroy(&s->sess_mu); free(s); return st; }
  }

  st = pn_tcp_listen(s->cfg.host ? s->cfg.host : "127.0.0.1", s->cfg.pooriat,
                     s->cfg.backlog > 0 ? s->cfg.backlog : 64,
                     PN_FAMILY_ANY, false, &s->listen_sock, err);
  if (st != PN_OK) {
    pn_tls_ctx_free(s->tls_ctx);
    pn_guard_destroy(&s->guard);
    pthread_mutex_destroy(&s->sess_mu);
    free(s);
    return st;
  }
  pn_addr_t la;
  if (pn_sock_local_addr(&s->listen_sock, &la, NULL) == PN_OK) s->bound_port = la.pooriat;
  *out = s;
  return PN_OK;
}

uint16_t pn_msg_server_port(const pn_msg_server_t *srv) { return srv ? srv->bound_port : 0; }

pn_status_t pn_msg_server_start(pn_msg_server_t *srv, pn_error_t *err) {
  if (!srv || srv->started) return pn_err_set(err, PN_ERR_BAD_STATE, "already started");
  if (pn_wake_pair(srv->wake_fds, err) == PN_OK) pn_cancel_attach_wake_fd(&srv->cancel, srv->wake_fds[1]);
  if (pthread_create(&srv->accept_thread, NULL, msg_accept_loop, srv) != 0) {
    return pn_err_set(err, PN_ERR_IO, "cannot start accept thread");
  }
  srv->started = true;
  return PN_OK;
}

void pn_msg_server_stop(pn_msg_server_t *srv) {
  if (!srv || !srv->started) return;
  pn_cancel_trigger(&srv->cancel);
  pthread_join(srv->accept_thread, NULL);
  srv->started = false;
}

void pn_msg_server_destroy(pn_msg_server_t *srv) {
  if (!srv) return;
  pn_msg_server_stop(srv);
  pn_sock_close(&srv->listen_sock);
  if (srv->wake_fds[0] >= 0) close(srv->wake_fds[0]);
  if (srv->wake_fds[1] >= 0) close(srv->wake_fds[1]);
  pn_tls_ctx_free(srv->tls_ctx);
  pn_guard_destroy(&srv->guard);
  pthread_mutex_destroy(&srv->sess_mu);
  free(srv);
}

pn_status_t pn_msg_server_broadcast(pn_msg_server_t *srv, uint8_t msg_type,
                                    const uint8_t *payload, size_t len,
                                    uint32_t exclude_session_id) {
  if (!srv) return PN_ERR_INVALID_ARG;
  pthread_mutex_lock(&srv->sess_mu);
  for (sess_node_t *n = srv->sessions; n; n = n->next) {
    if (n->sess.session_id == exclude_session_id) continue;
    pthread_mutex_lock(&n->write_mu);
    (void)pn_msg_send(n->sess.fd, n->sess.tls, msg_type, payload, len,
                      srv->cfg.max_msg_bytes, 2000, NULL);
    pthread_mutex_unlock(&n->write_mu);
  }
  pthread_mutex_unlock(&srv->sess_mu);
  return PN_OK;
}
