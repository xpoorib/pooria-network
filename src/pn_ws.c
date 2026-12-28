#include "pn_ws.h"
#include "pn_time.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

void pn_ws_opts_default(pn_ws_opts_t *opts) {
  if (!opts) return;
  memset(opts, 0, sizeof(*opts));
  opts->timeout_ms = PN_DEFAULT_TIMEOUT_MS;
  opts->max_frame_bytes = PN_MAX_WS_FRAME_BYTES;
  opts->max_msg_bytes = PN_MAX_WS_MSG_BYTES;
}

pn_status_t pn_ws_compute_accept(const char *client_key, char out_accept[32]) {
  if (!client_key || !*client_key || !out_accept) return PN_ERR_INVALID_ARG;
  char combined[256];
  int n = snprintf(combined, sizeof(combined), "%s%s", client_key, WS_GUID);
  if (n <= 0 || (size_t)n >= sizeof(combined)) return PN_ERR_LIMIT_EXCEEDED;
  uint8_t digest[20];
  pn_status_t st = pn_crypto_sha1((const uint8_t *)combined, (size_t)n, digest);
  if (st != PN_OK) return st;
  size_t olen = 0;
  return pn_base64_encode(digest, sizeof(digest), out_accept, 32, &olen);
}

static pn_status_t ws_send_raw(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                               int32_t timeout_ms, pn_error_t *err) {
  size_t sent = 0;
  if (ws->tls) return pn_tls_write_all(ws->tls, data, len, timeout_ms, NULL, &sent, err);
  return pn_tcp_send_all(&ws->sock, data, len, timeout_ms, NULL, &sent, err);
}

static pn_status_t ws_recv_exact(pn_ws_conn_t *ws, uint8_t *buf, size_t len,
                                 uint64_t deadline, const pn_cancel_t *cancel,
                                 pn_error_t *err) {
  size_t done = 0;
  while (done < len) {
    size_t got = 0;
    int32_t rem = pn_deadline_remaining_ms(deadline);
    pn_status_t st = ws->tls
      ? pn_tls_read(ws->tls, buf + done, len - done, rem, cancel, &got, err)
      : pn_tcp_recv_some(&ws->sock, buf + done, len - done, rem, cancel, &got, err);
    if (st == PN_ERR_WOULDBLOCK) continue;
    if (st != PN_OK) return st;
    if (got == 0) return pn_err_set(err, PN_ERR_CLOSED, "WebSocket peer closed");
    done += got;
  }
  return PN_OK;
}

static pn_status_t ws_send_frame(pn_ws_conn_t *ws, pn_ws_opcode_t op,
                                 const uint8_t *data, size_t len,
                                 int32_t timeout_ms, pn_error_t *err) {
  pn_err_clear(err);
  if (!ws || ws->closed) return pn_err_set(err, PN_ERR_CLOSED, "WebSocket is closed");
  if (len > ws->max_frame_bytes) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "WebSocket frame too large");
  if (op >= 0x8 && len > 125) return pn_err_set(err, PN_ERR_PROTOCOL, "control frame payload > 125");

  uint8_t hdr[14];
  size_t hlen = 0;
  hdr[hlen++] = (uint8_t)(0x80u | ((uint8_t)op & 0x0Fu));
  uint8_t mask_bit = ws->is_client ? 0x80u : 0x00u;
  if (len < 126) {
    hdr[hlen++] = (uint8_t)(mask_bit | (uint8_t)len);
  } else if (len <= 0xFFFFu) {
    hdr[hlen++] = (uint8_t)(mask_bit | 126u);
    hdr[hlen++] = (uint8_t)(len >> 8);
    hdr[hlen++] = (uint8_t)(len & 0xFFu);
  } else {
    hdr[hlen++] = (uint8_t)(mask_bit | 127u);
    uint64_t l64 = (uint64_t)len;
    for (int i = 7; i >= 0; i--) hdr[hlen++] = (uint8_t)((l64 >> (i * 8)) & 0xFFu);
  }

  uint8_t mask[4] = {0};
  if (ws->is_client) {
    pn_status_t st = pn_crypto_random_bytes(mask, 4);
    if (st != PN_OK) return pn_err_set(err, st, "CSPRNG failed for WS mask");
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;
  }

  pn_status_t st = ws_send_raw(ws, hdr, hlen, timeout_ms, err);
  if (st != PN_OK || len == 0) return st;

  if (!ws->is_client) {
    return ws_send_raw(ws, data, len, timeout_ms, err);
  }
  uint8_t *masked = (uint8_t *)malloc(len);
  if (!masked) return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  for (size_t i = 0; i < len; i++) masked[i] = data[i] ^ mask[i & 3u];
  st = ws_send_raw(ws, masked, len, timeout_ms, err);
  free(masked);
  return st;
}

pn_status_t pn_ws_connect(const char *url, const pn_ws_opts_t *opts,
                          pn_ws_conn_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!url || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid WS connect args");
  *out = NULL;
  pn_ws_opts_t def;
  if (!opts) { pn_ws_opts_default(&def); opts = &def; }

  pn_url_t u;
  pn_status_t st = pn_url_parse(url, &u, err);
  if (st != PN_OK) return st;
  if (strcmp(u.scheme, "ws") != 0 && strcmp(u.scheme, "wss") != 0) {
    return pn_err_set(err, PN_ERR_UNSUPPORTED, "WebSocket URL must use ws:// or wss://");
  }

  int32_t timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : PN_DEFAULT_TIMEOUT_MS;
  uint64_t deadline = pn_deadline_after(timeout_ms);

  pn_sock_t sock = PN_INVALID_SOCK;
  st = pn_tcp_connect(u.host, u.pooriat, PN_FAMILY_ANY, pn_deadline_remaining_ms(deadline),
                      opts->cancel, &sock, NULL, NULL, NULL, err);
  if (st != PN_OK) return st;

  pn_tls_conn_t *tls = NULL;
  if (u.is_tls) {
    pn_tls_config_t tcfg;
    pn_tls_config_default_client(&tcfg);
    tcfg.ca_file = opts->ca_file;
    tcfg.insecure_skip_verify = opts->insecure_skip_verify;
    tcfg.verify_peer = !opts->insecure_skip_verify;
    pn_tls_ctx_t *tctx = NULL;
    st = pn_tls_ctx_create(&tcfg, &tctx, err);
    if (st != PN_OK) { pn_sock_close(&sock); return st; }
    st = pn_tls_connect(tctx, sock.fd, u.host, pn_deadline_remaining_ms(deadline),
                        opts->cancel, &tls, NULL, err);
    pn_tls_ctx_free(tctx);
    if (st != PN_OK) { pn_sock_close(&sock); return st; }
  }

  uint8_t nonce[16];
  st = pn_crypto_random_bytes(nonce, sizeof(nonce));
  if (st != PN_OK) {
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return pn_err_set(err, st, "CSPRNG failed for Sec-WebSocket-Key");
  }
  char key_b64[32];
  size_t klen = 0;
  pn_base64_encode(nonce, sizeof(nonce), key_b64, sizeof(key_b64), &klen);
  char expected_accept[32];
  st = pn_ws_compute_accept(key_b64, expected_accept);
  if (st != PN_OK) {
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return pn_err_set(err, st, "WebSocket key derivation failed");
  }

  pn_ws_conn_t *ws = (pn_ws_conn_t *)calloc(1, sizeof(*ws));
  if (!ws) {
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
    return PN_ERR_NOMEM;
  }
  ws->sock = sock;
  ws->tls = tls;
  ws->is_client = true;
  ws->max_frame_bytes = opts->max_frame_bytes > 0 ? opts->max_frame_bytes : PN_MAX_WS_FRAME_BYTES;
  ws->max_msg_bytes = opts->max_msg_bytes > 0 ? opts->max_msg_bytes : PN_MAX_WS_MSG_BYTES;

  pn_buf_t req;
  pn_buf_init(&req, 4096);
  pn_buf_appendf(&req,
    "GET %s%s%s HTTP/1.1\r\n"
    "Host: %s:%u\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Key: %s\r\n"
    "Sec-WebSocket-Version: 13\r\n\r\n",
    u.path, u.query[0] ? "?" : "", u.query,
    u.host, (unsigned)u.pooriat, key_b64);
  st = ws_send_raw(ws, req.data, req.len, pn_deadline_remaining_ms(deadline), err);
  pn_buf_free(&req);
  if (st != PN_OK) { pn_ws_close(ws); return st; }

  pn_buf_t resp;
  pn_buf_init(&resp, 16384);
  bool got_head = false;
  while (!got_head && resp.len < 8192) {
    uint8_t b = 0;
    st = ws_recv_exact(ws, &b, 1, deadline, opts->cancel, err);
    if (st != PN_OK) { pn_buf_free(&resp); pn_ws_close(ws); return st; }
    pn_buf_append_byte(&resp, b);
    if (resp.len >= 4 && memcmp(resp.data + resp.len - 4, "\r\n\r\n", 4) == 0) got_head = true;
  }
  if (!got_head || resp.len < 12 || memcmp(resp.data, "HTTP/1.1 101", 12) != 0) {
    pn_buf_free(&resp);
    pn_ws_close(ws);
    return pn_err_set(err, PN_ERR_PROTOCOL, "WebSocket handshake rejected");
  }
  /* Verify Sec-WebSocket-Accept (RFC 6455 §4.1) */
  if (!strstr((const char *)resp.data, expected_accept)) {
    pn_buf_free(&resp);
    pn_ws_close(ws);
    return pn_err_set(err, PN_ERR_PROTOCOL, "WebSocket Sec-WebSocket-Accept mismatch");
  }
  pn_buf_free(&resp);
  *out = ws;
  return PN_OK;
}

pn_status_t pn_ws_accept(pn_sock_t sock, pn_tls_conn_t *tls,
                         const pn_ws_opts_t *opts,
                         char *out_path, size_t path_sz,
                         pn_ws_conn_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out || !pn_sock_valid(&sock)) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid WS accept args");
  *out = NULL;
  pn_ws_opts_t def;
  if (!opts) { pn_ws_opts_default(&def); opts = &def; }
  int32_t timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : PN_DEFAULT_TIMEOUT_MS;
  uint64_t deadline = pn_deadline_after(timeout_ms);

  pn_ws_conn_t *ws = (pn_ws_conn_t *)calloc(1, sizeof(*ws));
  if (!ws) return PN_ERR_NOMEM;
  ws->sock = sock;
  ws->tls = tls;
  ws->is_client = false;
  ws->max_frame_bytes = opts->max_frame_bytes > 0 ? opts->max_frame_bytes : PN_MAX_WS_FRAME_BYTES;
  ws->max_msg_bytes = opts->max_msg_bytes > 0 ? opts->max_msg_bytes : PN_MAX_WS_MSG_BYTES;

  pn_buf_t req;
  pn_buf_init(&req, 16384);
  bool got_head = false;
  while (!got_head && req.len < 8192) {
    uint8_t b = 0;
    pn_status_t st = ws_recv_exact(ws, &b, 1, deadline, opts->cancel, err);
    if (st != PN_OK) { pn_buf_free(&req); free(ws); return st; }
    pn_buf_append_byte(&req, b);
    if (req.len >= 4 && memcmp(req.data + req.len - 4, "\r\n\r\n", 4) == 0) got_head = true;
  }
  if (!got_head) { pn_buf_free(&req); free(ws); return pn_err_set(err, PN_ERR_PROTOCOL, "incomplete WS upgrade"); }

  const char *raw = (const char *)req.data;
  if (out_path && path_sz > 0) {
    out_path[0] = '\0';
    if (memcmp(raw, "GET ", 4) == 0) {
      const char *sp = strchr(raw + 4, ' ');
      if (sp) {
        size_t plen = (size_t)(sp - (raw + 4));
        if (plen >= path_sz) plen = path_sz - 1;
        memcpy(out_path, raw + 4, plen);
        out_path[plen] = '\0';
      }
    }
  }

  /* Find Sec-WebSocket-Key case-insensitively */
  char key[128] = {0};
  const char *line = raw;
  while (*line) {
    const char *eol = strstr(line, "\r\n");
    if (!eol || eol == line) break;
    size_t llen = (size_t)(eol - line);
    if (llen > 18 && pn_strncasecmp(line, "Sec-WebSocket-Key:", 18) == 0) {
      const char *v = line + 18;
      while (*v == ' ' || *v == '\t') v++;
      size_t vlen = (size_t)(eol - v);
      while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
      if (vlen < sizeof(key)) { memcpy(key, v, vlen); key[vlen] = '\0'; }
      break;
    }
    line = eol + 2;
  }
  pn_buf_free(&req);
  if (!key[0]) { free(ws); return pn_err_set(err, PN_ERR_PROTOCOL, "missing Sec-WebSocket-Key"); }

  char accept_val[32];
  pn_status_t st = pn_ws_compute_accept(key, accept_val);
  if (st != PN_OK) { free(ws); return pn_err_set(err, st, "accept computation failed"); }

  char resp[256];
  int rn = snprintf(resp, sizeof(resp),
    "HTTP/1.1 101 Switching Protocols\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Accept: %s\r\n\r\n", accept_val);
  st = ws_send_raw(ws, (const uint8_t *)resp, (size_t)rn, pn_deadline_remaining_ms(deadline), err);
  if (st != PN_OK) { free(ws); return st; }

  *out = ws;
  return PN_OK;
}

pn_status_t pn_ws_send_text(pn_ws_conn_t *ws, const char *text, size_t len,
                            int32_t timeout_ms, pn_error_t *err) {
  if (!pn_utf8_valid((const uint8_t *)text, len)) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "invalid UTF-8 in WebSocket text frame");
  }
  return ws_send_frame(ws, PN_WS_OP_TEXT, (const uint8_t *)text, len, timeout_ms, err);
}

pn_status_t pn_ws_send_binary(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                              int32_t timeout_ms, pn_error_t *err) {
  return ws_send_frame(ws, PN_WS_OP_BINARY, data, len, timeout_ms, err);
}

pn_status_t pn_ws_send_ping(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                            int32_t timeout_ms, pn_error_t *err) {
  return ws_send_frame(ws, PN_WS_OP_PING, data, len, timeout_ms, err);
}

pn_status_t pn_ws_send_pong(pn_ws_conn_t *ws, const uint8_t *data, size_t len,
                            int32_t timeout_ms, pn_error_t *err) {
  return ws_send_frame(ws, PN_WS_OP_PONG, data, len, timeout_ms, err);
}

pn_status_t pn_ws_send_close(pn_ws_conn_t *ws, uint16_t code, const char *reason,
                             int32_t timeout_ms) {
  if (!ws || ws->closed) return PN_OK;
  uint8_t payload[125];
  payload[0] = (uint8_t)(code >> 8);
  payload[1] = (uint8_t)(code & 0xFFu);
  size_t rlen = reason ? strlen(reason) : 0;
  if (rlen > 123) rlen = 123;
  if (rlen > 0) memcpy(payload + 2, reason, rlen);
  pn_status_t st = ws_send_frame(ws, PN_WS_OP_CLOSE, payload, 2 + rlen, timeout_ms, NULL);
  ws->closed = true;
  ws->close_code = code;
  return st;
}

pn_status_t pn_ws_recv(pn_ws_conn_t *ws, pn_ws_opcode_t *out_op, pn_buf_t *out_payload,
                       int32_t timeout_ms, const pn_cancel_t *cancel, pn_error_t *err) {
  pn_err_clear(err);
  if (!ws || !out_payload) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid WS recv args");
  if (ws->closed) return PN_ERR_CLOSED;

  uint64_t deadline = pn_deadline_after(timeout_ms);
  pn_buf_clear(out_payload);
  bool assembling = false;
  pn_ws_opcode_t msg_op = PN_WS_OP_TEXT;

  for (;;) {
    uint8_t h2[2];
    pn_status_t st = ws_recv_exact(ws, h2, 2, deadline, cancel, err);
    if (st != PN_OK) return st;

    bool fin = (h2[0] & 0x80u) != 0;
    uint8_t rsv = (uint8_t)(h2[0] & 0x70u);
    pn_ws_opcode_t op = (pn_ws_opcode_t)(h2[0] & 0x0Fu);
    bool masked = (h2[1] & 0x80u) != 0;
    uint64_t plen = (uint64_t)(h2[1] & 0x7Fu);

    if (rsv != 0) return pn_err_set(err, PN_ERR_PROTOCOL, "non-zero RSV bits unsupported");
    /* Server MUST reject unmasked frames from clients; client expects unmasked from server. */
    if (!ws->is_client && !masked) return pn_err_set(err, PN_ERR_PROTOCOL, "unmasked client frame");
    if (ws->is_client && masked) return pn_err_set(err, PN_ERR_PROTOCOL, "masked server frame");

    if (plen == 126) {
      uint8_t ext[2];
      st = ws_recv_exact(ws, ext, 2, deadline, cancel, err);
      if (st != PN_OK) return st;
      plen = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (plen == 127) {
      uint8_t ext[8];
      st = ws_recv_exact(ws, ext, 8, deadline, cancel, err);
      if (st != PN_OK) return st;
      plen = 0;
      for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
    }

    if (op >= 0x8 && (!fin || plen > 125)) {
      return pn_err_set(err, PN_ERR_PROTOCOL, "invalid WebSocket control frame");
    }
    if (plen > ws->max_frame_bytes) {
      return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "WebSocket frame exceeds limit");
    }

    uint8_t mask[4] = {0};
    if (masked) {
      st = ws_recv_exact(ws, mask, 4, deadline, cancel, err);
      if (st != PN_OK) return st;
    }

    uint8_t *buf = NULL;
    if (plen > 0) {
      buf = (uint8_t *)malloc((size_t)plen);
      if (!buf) return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
      st = ws_recv_exact(ws, buf, (size_t)plen, deadline, cancel, err);
      if (st != PN_OK) { free(buf); return st; }
      if (masked) {
        for (size_t i = 0; i < (size_t)plen; i++) buf[i] ^= mask[i & 3u];
      }
    }

    if (op == PN_WS_OP_PING) {
      (void)pn_ws_send_pong(ws, buf, (size_t)plen, 5000, NULL);
      free(buf);
      continue;
    }
    if (op == PN_WS_OP_PONG) {
      free(buf);
      continue;
    }
    if (op == PN_WS_OP_CLOSE) {
      uint16_t code = 1000;
      if (plen >= 2 && buf) code = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
      ws->close_code = code;
      (void)pn_ws_send_close(ws, code, "", 1000);
      free(buf);
      if (out_op) *out_op = PN_WS_OP_CLOSE;
      return PN_ERR_CLOSED;
    }

    if (op == PN_WS_OP_CONT) {
      if (!assembling) { free(buf); return pn_err_set(err, PN_ERR_PROTOCOL, "unexpected continuation frame"); }
    } else if (op == PN_WS_OP_TEXT || op == PN_WS_OP_BINARY) {
      if (assembling) { free(buf); return pn_err_set(err, PN_ERR_PROTOCOL, "interleaved data frame"); }
      msg_op = op;
      assembling = true;
    } else {
      free(buf);
      return pn_err_set(err, PN_ERR_PROTOCOL, "unknown WebSocket opcode %d", (int)op);
    }

    if (out_payload->len + (size_t)plen > ws->max_msg_bytes) {
      free(buf);
      return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "WebSocket message exceeds limit");
    }
    if (plen > 0) {
      pn_buf_append(out_payload, buf, (size_t)plen);
      free(buf);
    }
    if (fin) {
      if (msg_op == PN_WS_OP_TEXT && !pn_utf8_valid(out_payload->data, out_payload->len)) {
        return pn_err_set(err, PN_ERR_PROTOCOL, "invalid UTF-8 in WebSocket text message");
      }
      if (out_op) *out_op = msg_op;
      return PN_OK;
    }
  }
}

void pn_ws_close(pn_ws_conn_t *ws) {
  if (!ws) return;
  if (ws->tls) { pn_tls_close(ws->tls); ws->tls = NULL; }
  pn_sock_close(&ws->sock);
  free(ws);
}
