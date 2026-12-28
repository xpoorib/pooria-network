#include "pn_http.h"
#include "pn_time.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool has_ctl_or_crlf(const char *s) {
  if (!s) return false;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p == '\r' || *p == '\n' || *p < 0x20u || *p == 0x7Fu) return true;
  }
  return false;
}

static bool valid_header_name(const char *s) {
  if (!s || !*s) return false;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p <= 0x20u || *p >= 0x7Fu || strchr("()<>@,;:\\\"/[]?={}", (char)*p)) return false;
  }
  return true;
}

static char *xstrdup(const char *s) {
  if (!s) return NULL;
  size_t n = strlen(s);
  char *p = (char *)malloc(n + 1);
  if (p) memcpy(p, s, n + 1);
  return p;
}

pn_status_t pn_url_parse(const char *url, pn_url_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!url || !*url || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "empty URL");
  size_t ulen = strlen(url);
  if (ulen > PN_MAX_URL_LEN) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "URL too long");
  if (has_ctl_or_crlf(url)) return pn_err_set(err, PN_ERR_PROTOCOL, "control char in URL");

  memset(out, 0, sizeof(*out));
  const char *sep = strstr(url, "://");
  if (!sep) return pn_err_set(err, PN_ERR_PROTOCOL, "missing URL scheme");
  size_t slen = (size_t)(sep - url);
  if (slen == 0 || slen >= sizeof(out->scheme)) return pn_err_set(err, PN_ERR_PROTOCOL, "invalid URL scheme");
  for (size_t i = 0; i < slen; i++) out->scheme[i] = (char)tolower((unsigned char)url[i]);
  out->scheme[slen] = '\0';

  if (strcmp(out->scheme, "http") == 0) {
    out->port = 80; out->is_tls = false;
  } else if (strcmp(out->scheme, "https") == 0) {
    out->port = 443; out->is_tls = true;
  } else if (strcmp(out->scheme, "ws") == 0) {
    out->port = 80; out->is_tls = false;
  } else if (strcmp(out->scheme, "wss") == 0) {
    out->port = 443; out->is_tls = true;
  } else {
    return pn_err_set(err, PN_ERR_UNSUPPORTED, "unsupported URL scheme '%s' (allowed: http, https, ws, wss)", out->scheme);
  }

  const char *p = sep + 3;
  const char *host_start = p;
  const char *host_end = NULL;
  if (*p == '[') {
    /* IPv6 literal */
    host_start = p + 1;
    host_end = strchr(host_start, ']');
    if (!host_end) return pn_err_set(err, PN_ERR_PROTOCOL, "unclosed IPv6 bracket in URL");
    p = host_end + 1;
  } else {
    while (*p && *p != ':' && *p != '/' && *p != '?' && *p != '#') p++;
    host_end = p;
  }
  size_t hlen = (size_t)(host_end - host_start);
  if (hlen == 0 || hlen > PN_MAX_HOST_LEN) return pn_err_set(err, PN_ERR_PROTOCOL, "invalid host in URL");
  memcpy(out->host, host_start, hlen);
  out->host[hlen] = '\0';

  if (*p == ':') {
    p++;
    if (!isdigit((unsigned char)*p)) return pn_err_set(err, PN_ERR_PROTOCOL, "invalid port in URL");
    long port = 0;
    while (isdigit((unsigned char)*p)) {
      port = port * 10 + (*p - '0');
      if (port > 65535) return pn_err_set(err, PN_ERR_PROTOCOL, "port out of range");
      p++;
    }
    if (port == 0) return pn_err_set(err, PN_ERR_PROTOCOL, "port 0 invalid in URL");
    out->port = (uint16_t)port;
  }

  const char *hash = strchr(p, '#');
  size_t rest_len = hash ? (size_t)(hash - p) : strlen(p);
  const char *q = (const char *)memchr(p, '?', rest_len);
  if (q) {
    size_t plen = (size_t)(q - p);
    if (plen == 0) {
      pn_strlcpy(out->path, "/", sizeof(out->path));
    } else if (plen < sizeof(out->path)) {
      memcpy(out->path, p, plen);
      out->path[plen] = '\0';
    } else {
      return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "URL path too long");
    }
    size_t qlen = rest_len - plen - 1;
    if (qlen >= sizeof(out->query)) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "URL query too long");
    memcpy(out->query, q + 1, qlen);
    out->query[qlen] = '\0';
  } else {
    if (rest_len == 0) {
      pn_strlcpy(out->path, "/", sizeof(out->path));
    } else if (rest_len < sizeof(out->path)) {
      memcpy(out->path, p, rest_len);
      out->path[rest_len] = '\0';
    } else {
      return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "URL path too long");
    }
  }
  return PN_OK;
}

void pn_http_headers_init(pn_http_headers_t *h) {
  if (h) memset(h, 0, sizeof(*h));
}

void pn_http_headers_free(pn_http_headers_t *h) {
  if (!h) return;
  for (size_t i = 0; i < h->count; i++) {
    free(h->items[i].name);
    free(h->items[i].value);
  }
  h->count = 0;
}

pn_status_t pn_http_headers_add(pn_http_headers_t *h, const char *name, const char *value, pn_error_t *err) {
  if (!h || !valid_header_name(name) || !value || has_ctl_or_crlf(value)) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "invalid HTTP header");
  }
  if (h->count >= PN_MAX_HTTP_HEADERS) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "too many HTTP headers");
  }
  char *nk = xstrdup(name);
  char *nv = xstrdup(value);
  if (!nk || !nv) {
    free(nk);
    free(nv);
    return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  }
  h->items[h->count].name = nk;
  h->items[h->count].value = nv;
  h->count++;
  return PN_OK;
}

pn_status_t pn_http_headers_set(pn_http_headers_t *h, const char *name, const char *value, pn_error_t *err) {
  if (!h || !valid_header_name(name) || !value || has_ctl_or_crlf(value)) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "invalid HTTP header");
  }
  for (size_t i = 0; i < h->count; i++) {
    if (pn_strcasecmp(h->items[i].name, name) == 0) {
      char *nv = xstrdup(value);
      if (!nv) return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
      free(h->items[i].value);
      h->items[i].value = nv;
      return PN_OK;
    }
  }
  return pn_http_headers_add(h, name, value, err);
}

const char *pn_http_headers_get(const pn_http_headers_t *h, const char *name) {
  if (!h || !name) return NULL;
  for (size_t i = 0; i < h->count; i++) {
    if (pn_strcasecmp(h->items[i].name, name) == 0) return h->items[i].value;
  }
  return NULL;
}

pn_status_t pn_http_query_get(const char *query, const char *key, char *dst, size_t dstsz) {
  if (!query || !key || !dst || dstsz == 0) return PN_ERR_INVALID_ARG;
  size_t klen = strlen(key);
  const char *p = query;
  while (*p) {
    const char *amp = strchr(p, '&');
    size_t part_len = amp ? (size_t)(amp - p) : strlen(p);
    const char *eq = (const char *)memchr(p, '=', part_len);
    if (eq && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
      const char *v = eq + 1;
      size_t vlen = part_len - klen - 1;
      size_t j = 0;
      for (size_t i = 0; i < vlen && j + 1 < dstsz; i++) {
        if (v[i] == '+') dst[j++] = ' ';
        else if (v[i] == '%' && i + 2 < vlen && isxdigit((unsigned char)v[i + 1]) && isxdigit((unsigned char)v[i + 2])) {
          char hx[3] = { v[i + 1], v[i + 2], '\0' };
          dst[j++] = (char)strtol(hx, NULL, 16);
          i += 2;
        } else dst[j++] = v[i];
      }
      dst[j] = '\0';
      return PN_OK;
    }
    if (!amp) break;
    p = amp + 1;
  }
  dst[0] = '\0';
  return PN_ERR_NOT_FOUND;
}

/* Transport helper for raw TCP or TLS */
static pn_status_t io_send(int fd, pn_tls_conn_t *tls, const uint8_t *data, size_t len,
                           int32_t timeout_ms, const pn_cancel_t *cancel, pn_error_t *err) {
  size_t sent = 0;
  if (tls) return pn_tls_write_all(tls, data, len, timeout_ms, cancel, &sent, err);
  pn_sock_t s = { fd, AF_UNSPEC, SOCK_STREAM, false };
  return pn_tcp_send_all(&s, data, len, timeout_ms, cancel, &sent, err);
}

static pn_status_t io_recv(int fd, pn_tls_conn_t *tls, uint8_t *buf, size_t max_len,
                           int32_t timeout_ms, const pn_cancel_t *cancel,
                           size_t *out_n, pn_error_t *err) {
  if (tls) return pn_tls_read(tls, buf, max_len, timeout_ms, cancel, out_n, err);
  pn_sock_t s = { fd, AF_UNSPEC, SOCK_STREAM, false };
  return pn_tcp_recv_some(&s, buf, max_len, timeout_ms, cancel, out_n, err);
}

/* Read until "\r\n\r\n" header terminator, keeping overflow bytes in `rbuf`. */
static pn_status_t read_http_head(int fd, pn_tls_conn_t *tls, pn_buf_t *rbuf,
                                  size_t max_hdr_bytes, uint64_t deadline,
                                  const pn_cancel_t *cancel, size_t *out_head_end,
                                  pn_error_t *err) {
  for (;;) {
    if (rbuf->len >= 4) {
      for (size_t i = 0; i + 3 < rbuf->len; i++) {
        if (rbuf->data[i] == '\r' && rbuf->data[i + 1] == '\n' &&
            rbuf->data[i + 2] == '\r' && rbuf->data[i + 3] == '\n') {
          *out_head_end = i + 4;
          return PN_OK;
        }
      }
    }
    if (rbuf->len >= max_hdr_bytes) {
      return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "HTTP headers exceed %zu bytes", max_hdr_bytes);
    }
    uint8_t tmp[4096];
    size_t got = 0;
    pn_status_t st = io_recv(fd, tls, tmp, sizeof(tmp), pn_deadline_remaining_ms(deadline), cancel, &got, err);
    if (st == PN_ERR_WOULDBLOCK) continue;
    if (st != PN_OK) return st;
    if (got == 0) return pn_err_set(err, PN_ERR_CLOSED, "peer closed before HTTP headers completed");
    st = pn_buf_append(rbuf, tmp, got);
    if (st != PN_OK) return pn_err_set(err, st, "HTTP header buffer exceeded");
  }
}

static pn_status_t parse_header_lines(const char *head, size_t len, pn_http_headers_t *hdrs, pn_error_t *err) {
  size_t pos = 0;
  while (pos < len) {
    const char *eol = (const char *)memchr(head + pos, '\n', len - pos);
    size_t line_len = eol ? (size_t)(eol - (head + pos)) : (len - pos);
    if (line_len > 0 && head[pos + line_len - 1] == '\r') line_len--;
    if (line_len == 0) break;
    const char *colon = (const char *)memchr(head + pos, ':', line_len);
    if (!colon) return pn_err_set(err, PN_ERR_PROTOCOL, "malformed HTTP header line");
    size_t nlen = (size_t)(colon - (head + pos));
    if (nlen == 0 || nlen > 256) return pn_err_set(err, PN_ERR_PROTOCOL, "invalid header name length");
    char name[257];
    memcpy(name, head + pos, nlen);
    name[nlen] = '\0';
    const char *v = colon + 1;
    size_t vlen = line_len - nlen - 1;
    while (vlen > 0 && (*v == ' ' || *v == '\t')) { v++; vlen--; }
    while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
    char *val = (char *)malloc(vlen + 1);
    if (!val) return PN_ERR_NOMEM;
    memcpy(val, v, vlen);
    val[vlen] = '\0';
    pn_status_t st = pn_http_headers_add(hdrs, name, val, err);
    free(val);
    if (st != PN_OK) return st;
    if (!eol) break;
    pos = (size_t)(eol - head) + 1;
  }
  return PN_OK;
}

static pn_status_t read_chunked_body(int fd, pn_tls_conn_t *tls, pn_buf_t *rbuf,
                                     size_t max_body_bytes, uint64_t deadline,
                                     const pn_cancel_t *cancel,
                                     pn_buf_t *out_body,
                                     pn_status_t (*on_chunk)(const uint8_t *, size_t, void *),
                                     void *userdata, pn_error_t *err) {
  size_t total = 0;
  for (;;) {
    /* Need chunk-size line ending in \r\n */
    const uint8_t *eol = NULL;
    for (;;) {
      for (size_t i = 0; i + 1 < rbuf->len; i++) {
        if (rbuf->data[i] == '\r' && rbuf->data[i + 1] == '\n') { eol = rbuf->data + i; break; }
      }
      if (eol) break;
      if (rbuf->len > 4096) return pn_err_set(err, PN_ERR_PROTOCOL, "chunk size line too long");
      uint8_t tmp[4096];
      size_t got = 0;
      pn_status_t st = io_recv(fd, tls, tmp, sizeof(tmp), pn_deadline_remaining_ms(deadline), cancel, &got, err);
      if (st == PN_ERR_WOULDBLOCK) continue;
      if (st != PN_OK) return st;
      if (got == 0) return pn_err_set(err, PN_ERR_CLOSED, "truncated chunked response");
      pn_buf_append(rbuf, tmp, got);
    }
    size_t lline = (size_t)(eol - rbuf->data);
    char sbuf[32];
    size_t cpy = lline >= sizeof(sbuf) ? sizeof(sbuf) - 1 : lline;
    memcpy(sbuf, rbuf->data, cpy);
    sbuf[cpy] = '\0';
    char *endp = NULL;
    unsigned long chunk_sz = strtoul(sbuf, &endp, 16);
    if (endp == sbuf) return pn_err_set(err, PN_ERR_PROTOCOL, "invalid chunk size");
    pn_buf_consume(rbuf, lline + 2);

    if (chunk_sz == 0) {
      /* Consume trailing CRLF (optional trailers ignored if empty) */
      while (rbuf->len < 2) {
        uint8_t tmp[64];
        size_t got = 0;
        pn_status_t st = io_recv(fd, tls, tmp, sizeof(tmp), pn_deadline_remaining_ms(deadline), cancel, &got, err);
        if (st == PN_ERR_WOULDBLOCK) continue;
        if (st != PN_OK || got == 0) break;
        pn_buf_append(rbuf, tmp, got);
      }
      return PN_OK;
    }
    if (total + chunk_sz > max_body_bytes) {
      return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "HTTP body exceeds %zu bytes", max_body_bytes);
    }

    size_t need = chunk_sz + 2;
    while (rbuf->len < need) {
      uint8_t tmp[8192];
      size_t got = 0;
      pn_status_t st = io_recv(fd, tls, tmp, sizeof(tmp), pn_deadline_remaining_ms(deadline), cancel, &got, err);
      if (st == PN_ERR_WOULDBLOCK) continue;
      if (st != PN_OK) return st;
      if (got == 0) return pn_err_set(err, PN_ERR_CLOSED, "truncated chunk payload");
      st = pn_buf_append(rbuf, tmp, got);
      if (st != PN_OK) return pn_err_set(err, st, "chunk buffer error");
    }
    if (on_chunk) {
      pn_status_t cst = on_chunk(rbuf->data, chunk_sz, userdata);
      if (cst != PN_OK) return cst;
    } else if (out_body) {
      pn_status_t st = pn_buf_append(out_body, rbuf->data, chunk_sz);
      if (st != PN_OK) return pn_err_set(err, st, "HTTP body limit exceeded");
    }
    total += chunk_sz;
    pn_buf_consume(rbuf, need);
  }
}

void pn_http_client_opts_default(pn_http_client_opts_t *opts) {
  if (!opts) return;
  memset(opts, 0, sizeof(*opts));
  opts->timeout_ms = PN_DEFAULT_TIMEOUT_MS;
  opts->max_body_bytes = PN_MAX_HTTP_BODY_BYTES;
  opts->max_redirects = PN_MAX_HTTP_REDIRECTS;
  opts->user_agent = "POORIA-Network/" POORIA_NET_VERSION_STR;
}

void pn_http_resp_init(pn_http_resp_t *r) {
  if (!r) return;
  memset(r, 0, sizeof(*r));
  pn_http_headers_init(&r->headers);
  pn_buf_init(&r->body, PN_MAX_HTTP_BODY_BYTES);
}

void pn_http_resp_free(pn_http_resp_t *r) {
  if (!r) return;
  pn_http_headers_free(&r->headers);
  pn_buf_free(&r->body);
}

static pn_status_t http_do_once(const pn_http_client_opts_t *opts, const pn_http_req_t *req,
                                const pn_url_t *u, pn_http_resp_t *resp, pn_error_t *err) {
  uint64_t t_start = pn_now_monotonic_us();
  int32_t timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : PN_DEFAULT_TIMEOUT_MS;
  uint64_t deadline = pn_deadline_after(timeout_ms);
  size_t max_body = opts->max_body_bytes > 0 ? opts->max_body_bytes : PN_MAX_HTTP_BODY_BYTES;
  const char *method = (req->method && *req->method) ? req->method : "GET";
  if (has_ctl_or_crlf(method)) return pn_err_set(err, PN_ERR_PROTOCOL, "invalid HTTP method");

  pn_pooled_conn_t *pooled = opts->pool ? pn_pool_acquire(opts->pool, u->scheme, u->host, u->port) : NULL;
  pn_sock_t sock = PN_INVALID_SOCK;
  pn_tls_conn_t *tls = NULL;
  pn_tls_ctx_t *own_ctx = NULL;
  bool reused = false;

  if (pooled) {
    sock = pooled->sock;
    tls = pooled->tls;
    reused = true;
  } else {
    pn_status_t st = pn_tcp_connect(u->host, u->port, PN_FAMILY_ANY,
                                    pn_deadline_remaining_ms(deadline), opts->cancel,
                                    &sock, NULL, &resp->dns_us, &resp->connect_us, err);
    if (opts->diag) pn_diag_record_dns(opts->diag);
    if (st != PN_OK) return st;

    if (u->is_tls) {
      pn_tls_ctx_t *tctx = opts->tls_ctx;
      if (!tctx) {
        pn_tls_config_t tcfg;
        pn_tls_config_default_client(&tcfg);
        tcfg.ca_file = opts->ca_file;
        tcfg.insecure_skip_verify = opts->insecure_skip_verify;
        tcfg.verify_peer = !opts->insecure_skip_verify;
        st = pn_tls_ctx_create(&tcfg, &own_ctx, err);
        if (st != PN_OK) { pn_sock_close(&sock); return st; }
        tctx = own_ctx;
      }
      st = pn_tls_connect(tctx, sock.fd, u->host, pn_deadline_remaining_ms(deadline),
                          opts->cancel, &tls, &resp->tls_us, err);
      if (opts->diag) pn_diag_record_tls(opts->diag);
      if (st != PN_OK) {
        if (own_ctx) pn_tls_ctx_free(own_ctx);
        pn_sock_close(&sock);
        return st;
      }
    }
  }
  resp->reused_conn = reused;
  if (tls) {
    pn_strlcpy(resp->tls_version, pn_tls_version(tls), sizeof(resp->tls_version));
    pn_strlcpy(resp->tls_cipher, pn_tls_cipher(tls), sizeof(resp->tls_cipher));
  }

  /* Build HTTP/1.1 request */
  pn_buf_t out;
  pn_buf_init(&out, PN_MAX_HTTP_HEADER_BYTES + req->body_len + 1024);
  bool is_default_port = (!u->is_tls && u->port == 80) || (u->is_tls && u->port == 443);
  bool is_v6 = strchr(u->host, ':') != NULL;
  if (u->query[0]) {
    pn_buf_appendf(&out, "%s %s?%s HTTP/1.1\r\n", method, u->path, u->query);
  } else {
    pn_buf_appendf(&out, "%s %s HTTP/1.1\r\n", method, u->path);
  }
  if (is_default_port) {
    pn_buf_appendf(&out, is_v6 ? "Host: [%s]\r\n" : "Host: %s\r\n", u->host);
  } else {
    pn_buf_appendf(&out, is_v6 ? "Host: [%s]:%u\r\n" : "Host: %s:%u\r\n", u->host, (unsigned)u->port);
  }
  if (!req->headers || !pn_http_headers_get(req->headers, "User-Agent")) {
    pn_buf_appendf(&out, "User-Agent: %s\r\n", opts->user_agent ? opts->user_agent : "POORIA-Network");
  }
  if (!req->headers || !pn_http_headers_get(req->headers, "Connection")) {
    pn_buf_append_str(&out, opts->pool ? "Connection: keep-alive\r\n" : "Connection: close\r\n");
  }
  if (req->headers) {
    for (size_t i = 0; i < req->headers->count; i++) {
      pn_buf_appendf(&out, "%s: %s\r\n", req->headers->items[i].name, req->headers->items[i].value);
    }
  }
  if (req->body_len > 0 && (!req->headers || !pn_http_headers_get(req->headers, "Content-Length"))) {
    pn_buf_appendf(&out, "Content-Length: %zu\r\n", req->body_len);
  }
  pn_buf_append_str(&out, "\r\n");
  if (req->body_len > 0) pn_buf_append(&out, req->body, req->body_len);

  pn_status_t st = io_send(sock.fd, tls, out.data, out.len,
                           pn_deadline_remaining_ms(deadline), opts->cancel, err);
  if (opts->diag && st == PN_OK) pn_diag_record_bytes(opts->diag, out.len, 0);
  pn_buf_free(&out);

  pn_buf_t rbuf;
  pn_buf_init(&rbuf, max_body + PN_MAX_HTTP_HEADER_BYTES + 1024);
  bool reusable = false;

  if (st == PN_OK) {
    size_t head_end = 0;
    st = read_http_head(sock.fd, tls, &rbuf, PN_MAX_HTTP_HEADER_BYTES, deadline, opts->cancel, &head_end, err);
    if (st == PN_OK) {
      /* Parse status line */
      const char *head = (const char *)rbuf.data;
      const char *eol = (const char *)memchr(head, '\n', head_end);
      size_t slen = eol ? (size_t)(eol - head) : head_end;
      if (slen > 0 && head[slen - 1] == '\r') slen--;
      if (slen < 12 || memcmp(head, "HTTP/1.", 7) != 0) {
        st = pn_err_set(err, PN_ERR_PROTOCOL, "invalid HTTP status line");
      } else {
        int code = atoi(head + 9);
        if (code < 100 || code > 599) {
          st = pn_err_set(err, PN_ERR_PROTOCOL, "invalid HTTP status code");
        } else {
          resp->status = code;
          if (slen > 13) {
            size_t rlen = slen - 13;
            if (rlen >= sizeof(resp->reason)) rlen = sizeof(resp->reason) - 1;
            memcpy(resp->reason, head + 13, rlen);
            resp->reason[rlen] = '\0';
          }
          if (eol) {
            size_t hstart = (size_t)(eol - head) + 1;
            st = parse_header_lines(head + hstart, head_end - hstart, &resp->headers, err);
          }
        }
      }
      if (st == PN_OK) {
        pn_buf_consume(&rbuf, head_end);
        const char *te = pn_http_headers_get(&resp->headers, "Transfer-Encoding");
        const char *cl = pn_http_headers_get(&resp->headers, "Content-Length");
        const char *conn_hdr = pn_http_headers_get(&resp->headers, "Connection");
        bool want_close = (conn_hdr && pn_strcasecmp(conn_hdr, "close") == 0);

        if (pn_strcasecmp(method, "HEAD") == 0 || resp->status == 204 || resp->status == 304) {
          reusable = !want_close;
        } else if (te && pn_strcasecmp(te, "chunked") == 0) {
          st = read_chunked_body(sock.fd, tls, &rbuf, max_body, deadline, opts->cancel,
                                 &resp->body, req->on_chunk, req->userdata, err);
          if (st == PN_OK && !want_close) reusable = true;
        } else if (cl) {
          long long need = atoll(cl);
          if (need < 0 || (uint64_t)need > (uint64_t)max_body) {
            st = pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "Content-Length exceeds limit");
          } else {
            size_t target = (size_t)need;
            size_t got_total = 0;
            if (rbuf.len > 0) {
              size_t take = rbuf.len > target ? target : rbuf.len;
              if (req->on_chunk) st = req->on_chunk(rbuf.data, take, req->userdata);
              else st = pn_buf_append(&resp->body, rbuf.data, take);
              got_total += take;
            }
            while (st == PN_OK && got_total < target) {
              uint8_t tmp[8192];
              size_t ask = (target - got_total) < sizeof(tmp) ? (target - got_total) : sizeof(tmp);
              size_t got = 0;
              st = io_recv(sock.fd, tls, tmp, ask, pn_deadline_remaining_ms(deadline), opts->cancel, &got, err);
              if (st == PN_ERR_WOULDBLOCK) { st = PN_OK; continue; }
              if (st != PN_OK) break;
              if (got == 0) { st = pn_err_set(err, PN_ERR_CLOSED, "truncated HTTP response"); break; }
              if (req->on_chunk) st = req->on_chunk(tmp, got, req->userdata);
              else st = pn_buf_append(&resp->body, tmp, got);
              got_total += got;
            }
            if (st == PN_OK && !want_close) reusable = true;
          }
        } else {
          /* Read until EOF (not keep-alive reusable). */
          if (rbuf.len > 0) {
            if (req->on_chunk) st = req->on_chunk(rbuf.data, rbuf.len, req->userdata);
            else st = pn_buf_append(&resp->body, rbuf.data, rbuf.len);
          }
          while (st == PN_OK) {
            uint8_t tmp[8192];
            size_t got = 0;
            st = io_recv(sock.fd, tls, tmp, sizeof(tmp), pn_deadline_remaining_ms(deadline), opts->cancel, &got, err);
            if (st == PN_ERR_WOULDBLOCK) { st = PN_OK; continue; }
            if (st != PN_OK) break;
            if (got == 0) break;
            if (resp->body.len + got > max_body) {
              st = pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "HTTP response exceeded max_body_bytes");
              break;
            }
            if (req->on_chunk) st = req->on_chunk(tmp, got, req->userdata);
            else st = pn_buf_append(&resp->body, tmp, got);
          }
          reusable = false;
        }
      }
    }
  }

  pn_buf_free(&rbuf);
  if (opts->pool) {
    (void)pn_pool_release(opts->pool, u->scheme, u->host, u->port,
                          pooled, sock, tls, st == PN_OK && reusable);
  } else {
    if (tls) pn_tls_close(tls);
    pn_sock_close(&sock);
  }
  if (own_ctx) pn_tls_ctx_free(own_ctx);

  resp->total_us = pn_now_monotonic_us() - t_start;
  if (opts->diag) {
    pn_diag_record_request(opts->diag, st != PN_OK);
    pn_diag_record_latency_ms(opts->diag, (double)resp->total_us / 1000.0);
    if (st == PN_OK) pn_diag_record_bytes(opts->diag, 0, resp->body.len);
  }
  return st;
}

pn_status_t pn_http_do(const pn_http_client_opts_t *opts, const pn_http_req_t *req,
                       pn_http_resp_t *resp, pn_error_t *err) {
  pn_err_clear(err);
  if (!req || !req->url || !resp) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid HTTP request");
  pn_http_client_opts_t def;
  if (!opts) { pn_http_client_opts_default(&def); opts = &def; }

  char cur_url[PN_MAX_URL_LEN + 1];
  pn_strlcpy(cur_url, req->url, sizeof(cur_url));
  pn_http_req_t cur = *req;
  uint32_t max_redir = opts->max_redirects;

  for (uint32_t hop = 0; hop <= max_redir; hop++) {
    pn_url_t u;
    pn_status_t st = pn_url_parse(cur_url, &u, err);
    if (st != PN_OK) return st;
    if (strcmp(u.scheme, "http") != 0 && strcmp(u.scheme, "https") != 0) {
      return pn_err_set(err, PN_ERR_UNSUPPORTED, "HTTP client only supports http:// and https://");
    }
    pn_http_resp_free(resp);
    pn_http_resp_init(resp);
    st = http_do_once(opts, &cur, &u, resp, err);
    if (st != PN_OK) return st;

    if (resp->status == 301 || resp->status == 302 || resp->status == 303 ||
        resp->status == 307 || resp->status == 308) {
      const char *loc = pn_http_headers_get(&resp->headers, "Location");
      if (!loc || !*loc) return PN_OK;
      if (hop == max_redir) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "too many redirects");
      if (strstr(loc, "://")) {
        pn_strlcpy(cur_url, loc, sizeof(cur_url));
      } else if (loc[0] == '/') {
        snprintf(cur_url, sizeof(cur_url), "%s://%s:%u%s", u.scheme, u.host, (unsigned)u.pooriat, loc);
      } else {
        snprintf(cur_url, sizeof(cur_url), "%s://%s:%u/%s", u.scheme, u.host, (unsigned)u.pooriat, loc);
      }
      cur.url = cur_url;
      if (resp->status == 303) {
        cur.method = "GET"; cur.body = NULL; cur.body_len = 0;
      }
      continue;
    }
    return PN_OK;
  }
  return PN_OK;
}

pn_status_t pn_http_get(const char *url, const pn_http_client_opts_t *opts,
                        pn_http_resp_t *resp, pn_error_t *err) {
  pn_http_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = "GET";
  req.url = url;
  return pn_http_do(opts, &req, resp, err);
}

pn_status_t pn_http_post_json(const char *url, const char *json_body,
                              const pn_http_client_opts_t *opts,
                              pn_http_resp_t *resp, pn_error_t *err) {
  pn_http_headers_t h;
  pn_http_headers_init(&h);
  pn_http_headers_set(&h, "Content-Type", "application/json", NULL);
  pn_http_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = "POST";
  req.url = url;
  req.headers = &h;
  req.body = (const uint8_t *)(json_body ? json_body : "{}");
  req.body_len = strlen((const char *)req.body);
  pn_status_t st = pn_http_do(opts, &req, resp, err);
  pn_http_headers_free(&h);
  return st;
}

/* --- HTTP Server --- */
typedef struct {
  pn_http_middleware_cb cb;
  void *userdata;
} mw_entry_t;

struct pn_http_server {
  pn_http_server_cfg_t cfg;
  pn_sock_t listen_sock;
  pn_tls_ctx_t *tls_ctx;
  pn_resource_guard_t guard;
  pn_rate_limiter_t rl;
  bool has_rl;
  pn_http_route_t routes[PN_MAX_ROUTES];
  size_t route_count;
  mw_entry_t mws[16];
  size_t mw_count;
  pn_cancel_t cancel;
  int wake_fds[2];
  pthread_t accept_thread;
  bool started;
  uint16_t bound_port;
};

static const char *status_reason(int code) {
  switch (code) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "OK";
  }
}

const char *pn_http_req_param(const pn_http_server_req_t *req, const char *name) {
  if (!req || !name) return NULL;
  for (size_t i = 0; i < req->param_count; i++) {
    if (strcmp(req->params[i].name, name) == 0) return req->params[i].value;
  }
  return NULL;
}

pn_status_t pn_http_resp_set_bytes(pn_http_server_resp_t *resp, int status,
                                   const char *content_type, const uint8_t *data, size_t len) {
  if (!resp) return PN_ERR_INVALID_ARG;
  resp->status = status;
  pn_strlcpy(resp->reason, status_reason(status), sizeof(resp->reason));
  pn_buf_clear(&resp->body);
  if (content_type && *content_type) {
    pn_http_headers_set(&resp->headers, "Content-Type", content_type, NULL);
  }
  return (len > 0 && data) ? pn_buf_append(&resp->body, data, len) : PN_OK;
}

pn_status_t pn_http_resp_set_text(pn_http_server_resp_t *resp, int status, const char *text) {
  return pn_http_resp_set_bytes(resp, status, "text/plain; charset=utf-8",
                                (const uint8_t *)(text ? text : ""), text ? strlen(text) : 0);
}

pn_status_t pn_http_resp_set_json(pn_http_server_resp_t *resp, int status, const char *json) {
  return pn_http_resp_set_bytes(resp, status, "application/json; charset=utf-8",
                                (const uint8_t *)(json ? json : "{}"), json ? strlen(json) : 2);
}

static bool match_route(const char *pattern, const char *path, pn_http_server_req_t *req) {
  req->param_count = 0;
  const char *p = pattern;
  const char *s = path;
  while (*p && *s) {
    if (*p == ':') {
      p++;
      char name[32];
      size_t ni = 0;
      while (*p && *p != '/' && ni + 1 < sizeof(name)) name[ni++] = *p++;
      name[ni] = '\0';
      char val[128];
      size_t vi = 0;
      while (*s && *s != '/' && vi + 1 < sizeof(val)) val[vi++] = *s++;
      val[vi] = '\0';
      if (vi == 0) return false;
      if (req->param_count < PN_MAX_ROUTE_PARAMS) {
        pn_strlcpy(req->params[req->param_count].name, name, sizeof(req->params[0].name));
        pn_strlcpy(req->params[req->param_count].value, val, sizeof(req->params[0].value));
        req->param_count++;
      }
    } else if (*p == '*' && p[1] == '\0') {
      return true;
    } else {
      if (*p != *s) return false;
      p++; s++;
    }
  }
  return *p == '\0' && *s == '\0';
}

typedef struct {
  pn_http_server_t *srv;
  pn_sock_t client;
  char client_ip[64];
} conn_ctx_t;

static void *handle_client_thread(void *arg) {
  conn_ctx_t *cc = (conn_ctx_t *)arg;
  pn_http_server_t *srv = cc->srv;
  pn_sock_t sock = cc->client;
  char ip[64];
  pn_strlcpy(ip, cc->client_ip, sizeof(ip));
  free(cc);

  pn_tls_conn_t *tls = NULL;
  pn_error_t err;
  int32_t rto = srv->cfg.read_timeout_ms > 0 ? srv->cfg.read_timeout_ms : 10000;

  if (srv->tls_ctx) {
    if (pn_tls_accept(srv->tls_ctx, sock.fd, rto, &srv->cancel, &tls, &err) != PN_OK) {
      pn_sock_close(&sock);
      pn_guard_release(&srv->guard, ip);
      return NULL;
    }
  }

  pn_buf_t rbuf;
  pn_buf_init(&rbuf, srv->cfg.max_header_bytes + srv->cfg.max_body_bytes + 4096);

  for (int req_num = 0; req_num < 64 && !pn_cancel_is_set(&srv->cancel); req_num++) {
    uint64_t deadline = pn_deadline_after(rto);
    size_t head_end = 0;
    pn_status_t st = read_http_head(sock.fd, tls, &rbuf, srv->cfg.max_header_bytes,
                                    deadline, &srv->cancel, &head_end, &err);
    if (st != PN_OK) break;

    pn_http_server_req_t req;
    memset(&req, 0, sizeof(req));
    pn_http_headers_init(&req.headers);
    pn_buf_init(&req.body, srv->cfg.max_body_bytes);
    pn_strlcpy(req.client_ip, ip, sizeof(req.client_ip));
    req.is_tls = (tls != NULL);

    const char *head = (const char *)rbuf.data;
    const char *eol = (const char *)memchr(head, '\n', head_end);
    size_t rllen = eol ? (size_t)(eol - head) : head_end;
    if (rllen > 0 && head[rllen - 1] == '\r') rllen--;
    const char *sp1 = (const char *)memchr(head, ' ', rllen);
    if (!sp1) { pn_http_headers_free(&req.headers); pn_buf_free(&req.body); break; }
    size_t mlen = (size_t)(sp1 - head);
    if (mlen == 0 || mlen >= sizeof(req.method)) { pn_http_headers_free(&req.headers); pn_buf_free(&req.body); break; }
    memcpy(req.method, head, mlen);
    req.method[mlen] = '\0';

    const char *tgt = sp1 + 1;
    const char *sp2 = (const char *)memchr(tgt, ' ', rllen - mlen - 1);
    if (!sp2) { pn_http_headers_free(&req.headers); pn_buf_free(&req.body); break; }
    size_t tlen = (size_t)(sp2 - tgt);
    const char *qm = (const char *)memchr(tgt, '?', tlen);
    if (qm) {
      size_t plen = (size_t)(qm - tgt);
      if (plen < sizeof(req.path)) { memcpy(req.path, tgt, plen); req.path[plen] = '\0'; }
      size_t qlen = tlen - plen - 1;
      if (qlen < sizeof(req.query)) { memcpy(req.query, qm + 1, qlen); req.query[qlen] = '\0'; }
    } else if (tlen < sizeof(req.path)) {
      memcpy(req.path, tgt, tlen);
      req.path[tlen] = '\0';
    }

    if (eol) {
      size_t hstart = (size_t)(eol - head) + 1;
      st = parse_header_lines(head + hstart, head_end - hstart, &req.headers, &err);
    }
    pn_buf_consume(&rbuf, head_end);

    pn_http_server_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    pn_http_headers_init(&resp.headers);
    pn_buf_init(&resp.body, srv->cfg.max_body_bytes);
    resp.status = 404;
    pn_strlcpy(resp.reason, "Not Found", sizeof(resp.reason));
    resp.security_headers = true;

    const char *conn_hdr = pn_http_headers_get(&req.headers, "Connection");
    req.keep_alive = !(conn_hdr && pn_strcasecmp(conn_hdr, "close") == 0);

    if (st != PN_OK) {
      pn_http_resp_set_json(&resp, 400, "{\"error\":\"bad request\"}");
      req.keep_alive = false;
    } else if (srv->has_rl && !pn_ratelimit_allow(&srv->rl, ip)) {
      pn_http_resp_set_json(&resp, 429, "{\"error\":\"rate limit exceeded\"}");
      req.keep_alive = false;
    } else {
      const char *cl = pn_http_headers_get(&req.headers, "Content-Length");
      if (cl) {
        long long need = atoll(cl);
        if (need < 0 || (uint64_t)need > (uint64_t)srv->cfg.max_body_bytes) {
          pn_http_resp_set_json(&resp, 413, "{\"error\":\"payload too large\"}");
          req.keep_alive = false;
          goto send_resp;
        }
        size_t target = (size_t)need;
        while (rbuf.len < target) {
          uint8_t tmp[8192];
          size_t got = 0;
          st = io_recv(sock.fd, tls, tmp, sizeof(tmp), pn_deadline_remaining_ms(deadline), &srv->cancel, &got, &err);
          if (st == PN_ERR_WOULDBLOCK) continue;
          if (st != PN_OK || got == 0) { req.keep_alive = false; break; }
          pn_buf_append(&rbuf, tmp, got);
        }
        if (rbuf.len >= target) {
          pn_buf_append(&req.body, rbuf.data, target);
          pn_buf_consume(&rbuf, target);
        }
      }

      bool cont = true;
      for (size_t i = 0; i < srv->mw_count && cont; i++) {
        cont = srv->mws[i].cb(&req, &resp, srv->mws[i].userdata);
      }
      if (cont) {
        bool found = false;
        for (size_t i = 0; i < srv->route_count; i++) {
          if (pn_strcasecmp(srv->routes[i].method, req.method) == 0 || strcmp(srv->routes[i].method, "*") == 0) {
            if (match_route(srv->routes[i].pattern, req.path, &req)) {
              srv->routes[i].handler(&req, &resp, srv->routes[i].userdata);
              found = true;
              break;
            }
          }
        }
        if (!found) {
          pn_http_resp_set_json(&resp, 404, "{\"error\":\"not found\"}");
        }
      }
    }

send_resp:
    if (resp.security_headers) {
      if (!pn_http_headers_get(&resp.headers, "X-Content-Type-Options"))
        pn_http_headers_set(&resp.headers, "X-Content-Type-Options", "nosniff", NULL);
      if (!pn_http_headers_get(&resp.headers, "X-Frame-Options"))
        pn_http_headers_set(&resp.headers, "X-Frame-Options", "DENY", NULL);
    }
    pn_buf_t out;
    pn_buf_init(&out, PN_MAX_HTTP_HEADER_BYTES + resp.body.len + 1024);
    pn_buf_appendf(&out, "HTTP/1.1 %d %s\r\n", resp.status, resp.reason[0] ? resp.reason : status_reason(resp.status));
    for (size_t i = 0; i < resp.headers.count; i++) {
      pn_buf_appendf(&out, "%s: %s\r\n", resp.headers.items[i].name, resp.headers.items[i].value);
    }
    pn_buf_appendf(&out, "Content-Length: %zu\r\nConnection: %s\r\n\r\n",
                   resp.body.len, req.keep_alive ? "keep-alive" : "close");
    if (resp.body.len > 0) pn_buf_append(&out, resp.body.data, resp.body.len);
    (void)io_send(sock.fd, tls, out.data, out.len, rto, &srv->cancel, &err);
    if (srv->cfg.diag) {
      pn_diag_record_request(srv->cfg.diag, resp.status >= 500);
      pn_diag_record_bytes(srv->cfg.diag, out.len, req.body.len);
    }
    bool keep = req.keep_alive;
    pn_buf_free(&out);
    pn_http_headers_free(&resp.headers);
    pn_buf_free(&resp.body);
    pn_http_headers_free(&req.headers);
    pn_buf_free(&req.body);
    if (!keep) break;
  }

  pn_buf_free(&rbuf);
  if (tls) pn_tls_close(tls);
  pn_sock_close(&sock);
  pn_guard_release(&srv->guard, ip);
  return NULL;
}

static void *accept_loop(void *arg) {
  pn_http_server_t *srv = (pn_http_server_t *)arg;
  while (!pn_cancel_is_set(&srv->cancel)) {
    pn_sock_t client = PN_INVALID_SOCK;
    pn_addr_t peer;
    pn_error_t err;
    pn_status_t st = pn_tcp_accept(&srv->listen_sock, 250, &srv->cancel, &client, &peer, &err);
    if (st == PN_ERR_TIMEOUT || st == PN_ERR_WOULDBLOCK) continue;
    if (st == PN_ERR_CANCELLED || st != PN_OK) break;

    if (pn_guard_acquire(&srv->guard, peer.ip) != PN_OK) {
      const char *msg = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 19\r\nConnection: close\r\n\r\nserver busy/limited";
      (void)io_send(client.fd, NULL, (const uint8_t *)msg, strlen(msg), 1000, NULL, NULL);
      pn_sock_close(&client);
      continue;
    }

    conn_ctx_t *cc = (conn_ctx_t *)calloc(1, sizeof(*cc));
    if (!cc) { pn_sock_close(&client); pn_guard_release(&srv->guard, peer.ip); continue; }
    cc->srv = srv;
    cc->client = client;
    pn_strlcpy(cc->client_ip, peer.ip, sizeof(cc->client_ip));
    pthread_t th;
    if (pthread_create(&th, NULL, handle_client_thread, cc) != 0) {
      pn_sock_close(&client);
      pn_guard_release(&srv->guard, peer.ip);
      free(cc);
      continue;
    }
    pthread_detach(th);
  }
  return NULL;
}

void pn_http_server_cfg_default(pn_http_server_cfg_t *cfg) {
  if (!cfg) return;
  memset(cfg, 0, sizeof(*cfg));
  cfg->host = "127.0.0.1"; /* secure loopback default */
  cfg->port = 0;
  cfg->family = PN_FAMILY_ANY;
  cfg->backlog = 128;
  cfg->read_timeout_ms = 10000;
  cfg->max_header_bytes = PN_MAX_HTTP_HEADER_BYTES;
  cfg->max_body_bytes = PN_MAX_HTTP_BODY_BYTES;
  cfg->max_conns = PN_DEFAULT_MAX_CONNS;
  cfg->max_per_ip = PN_DEFAULT_MAX_PER_IP;
}

pn_status_t pn_http_server_create(const pn_http_server_cfg_t *cfg,
                                  pn_http_server_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null server output");
  pn_http_server_t *s = (pn_http_server_t *)calloc(1, sizeof(*s));
  if (!s) return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  if (cfg) s->cfg = *cfg;
  else pn_http_server_cfg_default(&s->cfg);
  s->listen_sock = PN_INVALID_SOCK;
  s->wake_fds[0] = -1;
  s->wake_fds[1] = -1;
  pn_cancel_init(&s->cancel);

  if (s->cfg.max_header_bytes == 0) s->cfg.max_header_bytes = PN_MAX_HTTP_HEADER_BYTES;
  if (s->cfg.max_body_bytes == 0) s->cfg.max_body_bytes = PN_MAX_HTTP_BODY_BYTES;

  pn_status_t st = pn_guard_init(&s->guard, s->cfg.max_conns, s->cfg.max_per_ip, s->cfg.max_body_bytes);
  if (st != PN_OK) { free(s); return st; }

  if (s->cfg.rate_limit_per_min > 0) {
    st = pn_ratelimit_init(&s->rl, s->cfg.rate_limit_per_min, 60000U, 4096);
    if (st != PN_OK) { pn_guard_destroy(&s->guard); free(s); return st; }
    s->has_rl = true;
  }

  if (s->cfg.cert_file && s->cfg.key_file) {
    pn_tls_config_t tcfg;
    pn_tls_config_default_server(&tcfg, s->cfg.cert_file, s->cfg.key_file);
    st = pn_tls_ctx_create(&tcfg, &s->tls_ctx, err);
    if (st != PN_OK) {
      if (s->has_rl) pn_ratelimit_destroy(&s->rl);
      pn_guard_destroy(&s->guard);
      free(s);
      return st;
    }
  }

  st = pn_tcp_listen(s->cfg.host, s->cfg.pooriat, s->cfg.backlog, s->cfg.family, s->cfg.dual_stack,
                     &s->listen_sock, err);
  if (st != PN_OK) {
    pn_tls_ctx_free(s->tls_ctx);
    if (s->has_rl) pn_ratelimit_destroy(&s->rl);
    pn_guard_destroy(&s->guard);
    free(s);
    return st;
  }
  pn_addr_t la;
  if (pn_sock_local_addr(&s->listen_sock, &la, NULL) == PN_OK) s->bound_port = la.pooriat;
  *out = s;
  return PN_OK;
}

pn_status_t pn_http_server_route(pn_http_server_t *srv, const char *method,
                                 const char *pattern, pn_http_handler_cb handler,
                                 void *userdata) {
  if (!srv || !method || !pattern || !handler) return PN_ERR_INVALID_ARG;
  if (srv->route_count >= PN_MAX_ROUTES) return PN_ERR_FULL;
  pn_http_route_t *r = &srv->routes[srv->route_count++];
  pn_strlcpy(r->method, method, sizeof(r->method));
  pn_strlcpy(r->pattern, pattern, sizeof(r->pattern));
  r->handler = handler;
  r->userdata = userdata;
  return PN_OK;
}

pn_status_t pn_http_server_use(pn_http_server_t *srv, pn_http_middleware_cb mw, void *userdata) {
  if (!srv || !mw) return PN_ERR_INVALID_ARG;
  if (srv->mw_count >= 16) return PN_ERR_FULL;
  srv->mws[srv->mw_count++] = (mw_entry_t){ mw, userdata };
  return PN_OK;
}

uint16_t pn_http_server_port(const pn_http_server_t *srv) {
  return srv ? srv->bound_port : 0;
}

pn_status_t pn_http_server_start(pn_http_server_t *srv, pn_error_t *err) {
  if (!srv || srv->started) return pn_err_set(err, PN_ERR_BAD_STATE, "server already started");
  if (pn_wake_pair(srv->wake_fds, err) == PN_OK) {
    pn_cancel_attach_wake_fd(&srv->cancel, srv->wake_fds[1]);
  }
  if (pthread_create(&srv->accept_thread, NULL, accept_loop, srv) != 0) {
    return pn_err_set(err, PN_ERR_IO, "failed to spawn HTTP accept thread");
  }
  srv->started = true;
  return PN_OK;
}

void pn_http_server_stop(pn_http_server_t *srv) {
  if (!srv || !srv->started) return;
  pn_cancel_trigger(&srv->cancel);
  pthread_join(srv->accept_thread, NULL);
  srv->started = false;
}

void pn_http_server_destroy(pn_http_server_t *srv) {
  if (!srv) return;
  pn_http_server_stop(srv);
  pn_sock_close(&srv->listen_sock);
  if (srv->wake_fds[0] >= 0) close(srv->wake_fds[0]);
  if (srv->wake_fds[1] >= 0) close(srv->wake_fds[1]);
  pn_tls_ctx_free(srv->tls_ctx);
  if (srv->has_rl) pn_ratelimit_destroy(&srv->rl);
  pn_guard_destroy(&srv->guard);
  free(srv);
}
