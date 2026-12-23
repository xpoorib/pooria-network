#include "pn_tls.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Established cryptographic library backend: OpenSSL 3.x.
 * Two compile modes:
 *  - POORIA_TLS_LINK_OPENSSL=1: direct link against openssl headers (-lssl -lcrypto)
 *  - default (headers absent): dynamic ABI load of libssl.so.3 / libcrypto.so.3
 * Zero custom cryptographic algorithms are implemented in either mode.
 */

#ifdef POORIA_TLS_LINK_OPENSSL

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static bool load_openssl(void) { return true; }

#define OSSL_CALL(fn) fn

#else /* dlopen ABI mode for OpenSSL 3.x */

#include <dlfcn.h>

typedef struct ssl_method_st SSL_METHOD;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct ssl_cipher_st SSL_CIPHER;
typedef struct x509_verify_param_st X509_VERIFY_PARAM;
typedef struct evp_md_st EVP_MD;
typedef struct engine_st ENGINE;

#define SSL_VERIFY_NONE                  0x00
#define SSL_VERIFY_PEER                  0x01
#define SSL_VERIFY_FAIL_IF_NO_PEER_CERT  0x02
#define SSL_FILETYPE_PEM                 1
#define SSL_ERROR_NONE                   0
#define SSL_ERROR_SSL                    1
#define SSL_ERROR_WANT_READ              2
#define SSL_ERROR_WANT_WRITE             3
#define SSL_ERROR_SYSCALL                5
#define SSL_ERROR_ZERO_RETURN            6
#define SSL_CTRL_MODE                    33
#define SSL_CTRL_SET_TLSEXT_HOSTNAME     55
#define SSL_CTRL_SET_MIN_PROTO_VERSION   123
#define TLSEXT_NAMETYPE_host_name        0
#define TLS1_2_VERSION                   0x0303
#define SSL_MODE_ENABLE_PARTIAL_WRITE    0x00000001L
#define SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER 0x00000002L
#define X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS 0x4
#define X509_V_OK                        0

typedef struct {
  bool tried;
  bool ok;
  void *libssl;
  void *libcrypto;

  const SSL_METHOD *(*TLS_client_method)(void);
  const SSL_METHOD *(*TLS_server_method)(void);
  SSL_CTX *(*SSL_CTX_new)(const SSL_METHOD *);
  void (*SSL_CTX_free)(SSL_CTX *);
  void (*SSL_CTX_set_verify)(SSL_CTX *, int, void *);
  int (*SSL_CTX_set_default_verify_paths)(SSL_CTX *);
  int (*SSL_CTX_load_verify_locations)(SSL_CTX *, const char *, const char *);
  int (*SSL_CTX_use_certificate_chain_file)(SSL_CTX *, const char *);
  int (*SSL_CTX_use_PrivateKey_file)(SSL_CTX *, const char *, int);
  int (*SSL_CTX_check_private_key)(const SSL_CTX *);
  long (*SSL_CTX_ctrl)(SSL_CTX *, int, long, void *);
  int (*SSL_CTX_set_alpn_protos)(SSL_CTX *, const unsigned char *, unsigned int);
  uint64_t (*SSL_CTX_set_options)(SSL_CTX *, uint64_t);
  int (*SSL_CTX_set_cipher_list)(SSL_CTX *, const char *);
  SSL *(*SSL_new)(SSL_CTX *);
  void (*SSL_free)(SSL *);
  int (*SSL_set_fd)(SSL *, int);
  long (*SSL_ctrl)(SSL *, int, long, void *);
  X509_VERIFY_PARAM *(*SSL_get0_param)(SSL *);
  int (*SSL_connect)(SSL *);
  int (*SSL_accept)(SSL *);
  int (*SSL_read)(SSL *, void *, int);
  int (*SSL_write)(SSL *, const void *, int);
  int (*SSL_shutdown)(SSL *);
  int (*SSL_get_error)(const SSL *, int);
  long (*SSL_get_verify_result)(const SSL *);
  const char *(*SSL_get_version)(const SSL *);
  const SSL_CIPHER *(*SSL_get_current_cipher)(const SSL *);
  const char *(*SSL_CIPHER_get_name)(const SSL_CIPHER *);
  int (*SSL_pending)(const SSL *);
  void (*SSL_get0_alpn_selected)(const SSL *, const unsigned char **, unsigned int *);

  int (*X509_VERIFY_PARAM_set_hostflags)(X509_VERIFY_PARAM *, unsigned int);
  int (*X509_VERIFY_PARAM_set1_host)(X509_VERIFY_PARAM *, const char *, size_t);
  int (*X509_VERIFY_PARAM_set1_ip_asc)(X509_VERIFY_PARAM *, const char *);
  const char *(*X509_verify_cert_error_string)(long);
  unsigned long (*ERR_get_error)(void);
  void (*ERR_error_string_n)(unsigned long, char *, size_t);
  const EVP_MD *(*EVP_sha1)(void);
  const EVP_MD *(*EVP_sha256)(void);
  int (*EVP_Digest)(const void *, size_t, unsigned char *, unsigned int *, const EVP_MD *, ENGINE *);
  int (*RAND_bytes)(unsigned char *, int);
} ossl_api_t;

static pthread_mutex_t g_ossl_mu = PTHREAD_MUTEX_INITIALIZER;
static ossl_api_t g_ossl;

static void *try_dlopen_list(const char **names) {
  for (int i = 0; names[i]; i++) {
    void *h = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
    if (h) return h;
  }
  return NULL;
}

#define LOAD_SYM(lib, field) do { \
  *(void **)(&g_ossl.field) = dlsym((lib), #field); \
  if (!g_ossl.field) goto fail; \
} while (0)

static bool load_openssl(void) {
  pthread_mutex_lock(&g_ossl_mu);
  if (g_ossl.tried) {
    bool r = g_ossl.ok;
    pthread_mutex_unlock(&g_ossl_mu);
    return r;
  }
  g_ossl.tried = true;
  static const char *ssl_names[] = {
    "libssl.so.3", "libssl.so.1.1", "libssl.3.dylib", "libssl.dylib", NULL
  };
  static const char *crypto_names[] = {
    "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.3.dylib", "libcrypto.dylib", NULL
  };
  g_ossl.libcrypto = try_dlopen_list(crypto_names);
  g_ossl.libssl = try_dlopen_list(ssl_names);
  if (!g_ossl.libssl || !g_ossl.libcrypto) goto fail;

  LOAD_SYM(g_ossl.libssl, TLS_client_method);
  LOAD_SYM(g_ossl.libssl, TLS_server_method);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_new);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_free);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_set_verify);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_set_default_verify_paths);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_load_verify_locations);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_use_certificate_chain_file);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_use_PrivateKey_file);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_check_private_key);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_ctrl);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_set_alpn_protos);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_set_options);
  LOAD_SYM(g_ossl.libssl, SSL_CTX_set_cipher_list);
  LOAD_SYM(g_ossl.libssl, SSL_new);
  LOAD_SYM(g_ossl.libssl, SSL_free);
  LOAD_SYM(g_ossl.libssl, SSL_set_fd);
  LOAD_SYM(g_ossl.libssl, SSL_ctrl);
  LOAD_SYM(g_ossl.libssl, SSL_get0_param);
  LOAD_SYM(g_ossl.libssl, SSL_connect);
  LOAD_SYM(g_ossl.libssl, SSL_accept);
  LOAD_SYM(g_ossl.libssl, SSL_read);
  LOAD_SYM(g_ossl.libssl, SSL_write);
  LOAD_SYM(g_ossl.libssl, SSL_shutdown);
  LOAD_SYM(g_ossl.libssl, SSL_get_error);
  LOAD_SYM(g_ossl.libssl, SSL_get_verify_result);
  LOAD_SYM(g_ossl.libssl, SSL_get_version);
  LOAD_SYM(g_ossl.libssl, SSL_get_current_cipher);
  LOAD_SYM(g_ossl.libssl, SSL_CIPHER_get_name);
  LOAD_SYM(g_ossl.libssl, SSL_pending);
  LOAD_SYM(g_ossl.libssl, SSL_get0_alpn_selected);

  LOAD_SYM(g_ossl.libcrypto, X509_VERIFY_PARAM_set_hostflags);
  LOAD_SYM(g_ossl.libcrypto, X509_VERIFY_PARAM_set1_host);
  LOAD_SYM(g_ossl.libcrypto, X509_VERIFY_PARAM_set1_ip_asc);
  LOAD_SYM(g_ossl.libcrypto, X509_verify_cert_error_string);
  LOAD_SYM(g_ossl.libcrypto, ERR_get_error);
  LOAD_SYM(g_ossl.libcrypto, ERR_error_string_n);
  LOAD_SYM(g_ossl.libcrypto, EVP_sha1);
  LOAD_SYM(g_ossl.libcrypto, EVP_sha256);
  LOAD_SYM(g_ossl.libcrypto, EVP_Digest);
  LOAD_SYM(g_ossl.libcrypto, RAND_bytes);

  g_ossl.ok = true;
  pthread_mutex_unlock(&g_ossl_mu);
  return true;

fail:
  g_ossl.ok = false;
  pthread_mutex_unlock(&g_ossl_mu);
  return false;
}

#define OSSL_CALL(fn) (g_ossl.fn)
#define SSL_CTX_set_min_proto_version(ctx, v) OSSL_CALL(SSL_CTX_ctrl)((ctx), SSL_CTRL_SET_MIN_PROTO_VERSION, (long)(v), NULL)
#define SSL_CTX_set_mode(ctx, m) OSSL_CALL(SSL_CTX_ctrl)((ctx), SSL_CTRL_MODE, (long)(m), NULL)
#define SSL_set_tlsext_host_name(s, name) OSSL_CALL(SSL_ctrl)((s), SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, (char *)(uintptr_t)(name))

#endif /* POORIA_TLS_LINK_OPENSSL */

struct pn_tls_ctx {
  SSL_CTX *ssl_ctx;
  bool is_server;
  bool verify_peer;
};

struct pn_tls_conn {
  SSL *ssl;
  int fd;
  bool peer_verified;
  char version[32];
  char cipher[64];
};

static void ossl_err_str(char *buf, size_t bufsz) {
  unsigned long e = OSSL_CALL(ERR_get_error)();
  if (e != 0) {
    OSSL_CALL(ERR_error_string_n)(e, buf, bufsz);
  } else {
    pn_strlcpy(buf, "unknown OpenSSL error", bufsz);
  }
}

bool pn_tls_available(void) {
  return load_openssl();
}

const char *pn_tls_backend_name(void) {
#ifdef POORIA_TLS_LINK_OPENSSL
  return "OpenSSL (linked)";
#else
  return load_openssl() ? "OpenSSL (dlopen libssl.so.3)" : "unavailable";
#endif
}

void pn_tls_config_default_client(pn_tls_config_t *cfg) {
  if (!cfg) return;
  memset(cfg, 0, sizeof(*cfg));
  cfg->is_server = false;
  cfg->verify_peer = true;
  cfg->insecure_skip_verify = false;
  cfg->min_version = TLS1_2_VERSION;
}

void pn_tls_config_default_server(pn_tls_config_t *cfg, const char *cert_file, const char *key_file) {
  if (!cfg) return;
  memset(cfg, 0, sizeof(*cfg));
  cfg->is_server = true;
  cfg->verify_peer = false;
  cfg->cert_file = cert_file;
  cfg->key_file = key_file;
  cfg->min_version = TLS1_2_VERSION;
}

static bool build_alpn_wire(const char *csv, unsigned char *out, unsigned int *out_len, size_t cap) {
  size_t pos = 0;
  const char *p = csv;
  while (p && *p) {
    while (*p == ' ' || *p == ',') p++;
    if (!*p) break;
    const char *end = p;
    while (*end && *end != ',' && *end != ' ') end++;
    size_t n = (size_t)(end - p);
    if (n == 0 || n > 255 || pos + 1 + n > cap) return false;
    out[pos++] = (unsigned char)n;
    memcpy(out + pos, p, n);
    pos += n;
    p = end;
  }
  if (pos == 0) return false;
  *out_len = (unsigned int)pos;
  return true;
}

pn_status_t pn_tls_ctx_create(const pn_tls_config_t *cfg, pn_tls_ctx_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!cfg || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid TLS config");
  *out = NULL;
  if (!load_openssl()) {
    return pn_err_set(err, PN_ERR_TLS_UNAVAILABLE, "OpenSSL runtime library not found");
  }

  const SSL_METHOD *method = cfg->is_server ? OSSL_CALL(TLS_server_method)() : OSSL_CALL(TLS_client_method)();
  if (!method) return pn_err_set(err, PN_ERR_TLS, "TLS method unavailable");

  SSL_CTX *sctx = OSSL_CALL(SSL_CTX_new)(method);
  if (!sctx) return pn_err_set(err, PN_ERR_TLS, "SSL_CTX_new failed");

  uint16_t min_ver = cfg->min_version >= TLS1_2_VERSION ? cfg->min_version : TLS1_2_VERSION;
  if (SSL_CTX_set_min_proto_version(sctx, min_ver) != 1) {
    OSSL_CALL(SSL_CTX_free)(sctx);
    return pn_err_set(err, PN_ERR_TLS, "failed to enforce minimum TLS 1.2");
  }

  SSL_CTX_set_mode(sctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  /* Disable legacy renegotiation (bit 30 in OpenSSL 3.x SSL_OP_NO_RENEGOTIATION). */
  (void)OSSL_CALL(SSL_CTX_set_options)(sctx, (uint64_t)1U << 30);
  /* Modern strong TLS 1.2 cipher suites (TLS 1.3 suites are enabled by default in OpenSSL 3). */
  (void)OSSL_CALL(SSL_CTX_set_cipher_list)(sctx,
      "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
      "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
      "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256");

  char ebuf[160];
  bool do_verify = cfg->is_server ? cfg->require_client_cert : (cfg->verify_peer && !cfg->insecure_skip_verify);

  if (cfg->ca_file || cfg->ca_path) {
    if (OSSL_CALL(SSL_CTX_load_verify_locations)(sctx, cfg->ca_file, cfg->ca_path) != 1) {
      ossl_err_str(ebuf, sizeof(ebuf));
      OSSL_CALL(SSL_CTX_free)(sctx);
      return pn_err_set(err, PN_ERR_TLS, "failed to load CA store: %s", ebuf);
    }
  } else if (!cfg->is_server && do_verify) {
    (void)OSSL_CALL(SSL_CTX_set_default_verify_paths)(sctx);
  }

  if (do_verify) {
    int mode = SSL_VERIFY_PEER | (cfg->is_server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
    OSSL_CALL(SSL_CTX_set_verify)(sctx, mode, NULL);
  } else {
    OSSL_CALL(SSL_CTX_set_verify)(sctx, SSL_VERIFY_NONE, NULL);
  }

  if (cfg->cert_file || cfg->key_file) {
    if (!cfg->cert_file || !cfg->key_file) {
      OSSL_CALL(SSL_CTX_free)(sctx);
      return pn_err_set(err, PN_ERR_INVALID_ARG, "both cert_file and key_file are required");
    }
    if (OSSL_CALL(SSL_CTX_use_certificate_chain_file)(sctx, cfg->cert_file) != 1) {
      ossl_err_str(ebuf, sizeof(ebuf));
      OSSL_CALL(SSL_CTX_free)(sctx);
      return pn_err_set(err, PN_ERR_TLS, "failed to load certificate '%s': %s", cfg->cert_file, ebuf);
    }
    if (OSSL_CALL(SSL_CTX_use_PrivateKey_file)(sctx, cfg->key_file, SSL_FILETYPE_PEM) != 1) {
      ossl_err_str(ebuf, sizeof(ebuf));
      OSSL_CALL(SSL_CTX_free)(sctx);
      return pn_err_set(err, PN_ERR_TLS, "failed to load private key '%s': %s", cfg->key_file, ebuf);
    }
    if (OSSL_CALL(SSL_CTX_check_private_key)(sctx) != 1) {
      ossl_err_str(ebuf, sizeof(ebuf));
      OSSL_CALL(SSL_CTX_free)(sctx);
      return pn_err_set(err, PN_ERR_TLS, "private key does not match certificate: %s", ebuf);
    }
  } else if (cfg->is_server) {
    OSSL_CALL(SSL_CTX_free)(sctx);
    return pn_err_set(err, PN_ERR_INVALID_ARG, "TLS server requires cert_file and key_file");
  }

  if (cfg->alpn && *cfg->alpn && !cfg->is_server) {
    unsigned char wire[256];
    unsigned int wire_len = 0;
    if (!build_alpn_wire(cfg->alpn, wire, &wire_len, sizeof(wire)) ||
        OSSL_CALL(SSL_CTX_set_alpn_protos)(sctx, wire, wire_len) != 0) {
      OSSL_CALL(SSL_CTX_free)(sctx);
      return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid ALPN protocol list");
    }
  }

  pn_tls_ctx_t *ctx = (pn_tls_ctx_t *)calloc(1, sizeof(*ctx));
  if (!ctx) {
    OSSL_CALL(SSL_CTX_free)(sctx);
    return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  }
  ctx->ssl_ctx = sctx;
  ctx->is_server = cfg->is_server;
  ctx->verify_peer = do_verify;
  *out = ctx;
  return PN_OK;
}

void pn_tls_ctx_free(pn_tls_ctx_t *ctx) {
  if (!ctx) return;
  if (ctx->ssl_ctx) OSSL_CALL(SSL_CTX_free)(ctx->ssl_ctx);
  free(ctx);
}

static void capture_metadata(pn_tls_conn_t *c, bool verify_expected) {
  const char *v = OSSL_CALL(SSL_get_version)(c->ssl);
  if (v) pn_strlcpy(c->version, v, sizeof(c->version));
  const SSL_CIPHER *cp = OSSL_CALL(SSL_get_current_cipher)(c->ssl);
  const char *cn = cp ? OSSL_CALL(SSL_CIPHER_get_name)(cp) : NULL;
  if (cn) pn_strlcpy(c->cipher, cn, sizeof(c->cipher));
  long vr = OSSL_CALL(SSL_get_verify_result)(c->ssl);
  c->peer_verified = verify_expected && (vr == X509_V_OK);
}

static pn_status_t wait_for_ssl_err(SSL *ssl, int fd, int ret, uint64_t deadline,
                                    const pn_cancel_t *cancel, pn_error_t *err) {
  int e = OSSL_CALL(SSL_get_error)(ssl, ret);
  if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
    int ev = (e == SSL_ERROR_WANT_READ) ? PN_POLL_READ : PN_POLL_WRITE;
    int rev = 0;
    return pn_sock_wait(fd, ev, pn_deadline_remaining_ms(deadline), cancel, &rev, err);
  }
  if (e == SSL_ERROR_ZERO_RETURN) return PN_ERR_CLOSED;
  long vr = OSSL_CALL(SSL_get_verify_result)(ssl);
  if (vr != X509_V_OK) {
    return pn_err_set(err, PN_ERR_TLS_VERIFY, "TLS cert verify failed: %s",
                      OSSL_CALL(X509_verify_cert_error_string)(vr));
  }
  char ebuf[160];
  ossl_err_str(ebuf, sizeof(ebuf));
  return pn_err_set(err, PN_ERR_TLS, "TLS error: %s", ebuf);
}

pn_status_t pn_tls_connect(pn_tls_ctx_t *ctx, int fd, const char *server_name,
                           int32_t timeout_ms, const pn_cancel_t *cancel,
                           pn_tls_conn_t **out, uint64_t *out_handshake_us,
                           pn_error_t *err) {
  pn_err_clear(err);
  if (!ctx || fd < 0 || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid TLS connect args");
  *out = NULL;

  pn_sock_t tmp = { fd, AF_UNSPEC, SOCK_STREAM, false };
  (void)pn_sock_set_nonblocking(&tmp, true, NULL);

  SSL *ssl = OSSL_CALL(SSL_new)(ctx->ssl_ctx);
  if (!ssl) return pn_err_set(err, PN_ERR_TLS, "SSL_new failed");
  if (OSSL_CALL(SSL_set_fd)(ssl, fd) != 1) {
    OSSL_CALL(SSL_free)(ssl);
    return pn_err_set(err, PN_ERR_TLS, "SSL_set_fd failed");
  }

  if (server_name && *server_name) {
    bool is_ip = pn_addr_is_ip_literal(server_name);
    if (!is_ip) {
      (void)SSL_set_tlsext_host_name(ssl, server_name);
    }
    if (ctx->verify_peer) {
      X509_VERIFY_PARAM *param = OSSL_CALL(SSL_get0_param)(ssl);
      if (!param) {
        OSSL_CALL(SSL_free)(ssl);
        return pn_err_set(err, PN_ERR_TLS, "SSL_get0_param failed");
      }
      OSSL_CALL(X509_VERIFY_PARAM_set_hostflags)(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
      int ok = is_ip
        ? OSSL_CALL(X509_VERIFY_PARAM_set1_ip_asc)(param, server_name)
        : OSSL_CALL(X509_VERIFY_PARAM_set1_host)(param, server_name, strlen(server_name));
      if (ok != 1) {
        OSSL_CALL(SSL_free)(ssl);
        return pn_err_set(err, PN_ERR_TLS_VERIFY, "failed to configure hostname verification for '%s'", server_name);
      }
    }
  }

  uint64_t t0 = pn_now_monotonic_us();
  uint64_t deadline = pn_deadline_after(timeout_ms > 0 ? timeout_ms : PN_DEFAULT_TIMEOUT_MS);
  for (;;) {
    int r = OSSL_CALL(SSL_connect)(ssl);
    if (r == 1) break;
    pn_status_t st = wait_for_ssl_err(ssl, fd, r, deadline, cancel, err);
    if (st != PN_OK) {
      OSSL_CALL(SSL_free)(ssl);
      return st;
    }
  }
  if (out_handshake_us) *out_handshake_us = pn_now_monotonic_us() - t0;

  pn_tls_conn_t *c = (pn_tls_conn_t *)calloc(1, sizeof(*c));
  if (!c) {
    OSSL_CALL(SSL_free)(ssl);
    return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  }
  c->ssl = ssl;
  c->fd = fd;
  capture_metadata(c, ctx->verify_peer);
  *out = c;
  return PN_OK;
}

pn_status_t pn_tls_accept(pn_tls_ctx_t *ctx, int fd,
                          int32_t timeout_ms, const pn_cancel_t *cancel,
                          pn_tls_conn_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!ctx || fd < 0 || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid TLS accept args");
  *out = NULL;

  pn_sock_t tmp = { fd, AF_UNSPEC, SOCK_STREAM, false };
  (void)pn_sock_set_nonblocking(&tmp, true, NULL);

  SSL *ssl = OSSL_CALL(SSL_new)(ctx->ssl_ctx);
  if (!ssl) return pn_err_set(err, PN_ERR_TLS, "SSL_new failed");
  if (OSSL_CALL(SSL_set_fd)(ssl, fd) != 1) {
    OSSL_CALL(SSL_free)(ssl);
    return pn_err_set(err, PN_ERR_TLS, "SSL_set_fd failed");
  }

  uint64_t deadline = pn_deadline_after(timeout_ms > 0 ? timeout_ms : PN_DEFAULT_TIMEOUT_MS);
  for (;;) {
    int r = OSSL_CALL(SSL_accept)(ssl);
    if (r == 1) break;
    pn_status_t st = wait_for_ssl_err(ssl, fd, r, deadline, cancel, err);
    if (st != PN_OK) {
      OSSL_CALL(SSL_free)(ssl);
      return st;
    }
  }

  pn_tls_conn_t *c = (pn_tls_conn_t *)calloc(1, sizeof(*c));
  if (!c) {
    OSSL_CALL(SSL_free)(ssl);
    return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  }
  c->ssl = ssl;
  c->fd = fd;
  capture_metadata(c, ctx->verify_peer);
  *out = c;
  return PN_OK;
}

pn_status_t pn_tls_read(pn_tls_conn_t *conn, uint8_t *buf, size_t max_len,
                        int32_t timeout_ms, const pn_cancel_t *cancel,
                        size_t *out_n, pn_error_t *err) {
  pn_err_clear(err);
  if (out_n) *out_n = 0;
  if (!conn || !conn->ssl || !buf || max_len == 0) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid TLS read args");
  }
  int chunk = max_len > (size_t)INT32_MAX ? INT32_MAX : (int)max_len;
  uint64_t deadline = pn_deadline_after(timeout_ms);
  for (;;) {
    int n = OSSL_CALL(SSL_read)(conn->ssl, buf, chunk);
    if (n > 0) {
      if (out_n) *out_n = (size_t)n;
      return PN_OK;
    }
    int e = OSSL_CALL(SSL_get_error)(conn->ssl, n);
    if (e == SSL_ERROR_ZERO_RETURN) {
      if (out_n) *out_n = 0;
      return PN_OK; /* clean TLS close_notify */
    }
    pn_status_t st = wait_for_ssl_err(conn->ssl, conn->fd, n, deadline, cancel, err);
    if (st != PN_OK) return st;
  }
}

pn_status_t pn_tls_write_all(pn_tls_conn_t *conn, const uint8_t *data, size_t len,
                             int32_t timeout_ms, const pn_cancel_t *cancel,
                             size_t *out_sent, pn_error_t *err) {
  pn_err_clear(err);
  if (out_sent) *out_sent = 0;
  if (!conn || !conn->ssl || (len > 0 && !data)) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid TLS write args");
  }
  uint64_t deadline = pn_deadline_after(timeout_ms);
  size_t done = 0;
  while (done < len) {
    size_t rem = len - done;
    int chunk = rem > (size_t)INT32_MAX ? INT32_MAX : (int)rem;
    int n = OSSL_CALL(SSL_write)(conn->ssl, data + done, chunk);
    if (n > 0) {
      done += (size_t)n;
      if (out_sent) *out_sent = done;
      continue;
    }
    pn_status_t st = wait_for_ssl_err(conn->ssl, conn->fd, n, deadline, cancel, err);
    if (st != PN_OK) return st;
  }
  return PN_OK;
}

size_t pn_tls_pending(const pn_tls_conn_t *conn) {
  if (!conn || !conn->ssl) return 0;
  int p = OSSL_CALL(SSL_pending)(conn->ssl);
  return p > 0 ? (size_t)p : 0;
}

void pn_tls_close(pn_tls_conn_t *conn) {
  if (!conn) return;
  if (conn->ssl) {
    (void)OSSL_CALL(SSL_shutdown)(conn->ssl);
    OSSL_CALL(SSL_free)(conn->ssl);
  }
  free(conn);
}

const char *pn_tls_version(const pn_tls_conn_t *conn) { return conn ? conn->version : ""; }
const char *pn_tls_cipher(const pn_tls_conn_t *conn) { return conn ? conn->cipher : ""; }
bool pn_tls_peer_verified(const pn_tls_conn_t *conn) { return conn && conn->peer_verified; }

pn_status_t pn_tls_alpn_selected(const pn_tls_conn_t *conn, char *buf, size_t bufsz) {
  if (!conn || !conn->ssl || !buf || bufsz == 0) return PN_ERR_INVALID_ARG;
  const unsigned char *proto = NULL;
  unsigned int plen = 0;
  OSSL_CALL(SSL_get0_alpn_selected)(conn->ssl, &proto, &plen);
  if (!proto || plen == 0) {
    buf[0] = '\0';
    return PN_ERR_NOT_FOUND;
  }
  if (plen >= bufsz) return PN_ERR_LIMIT_EXCEEDED;
  memcpy(buf, proto, plen);
  buf[plen] = '\0';
  return PN_OK;
}

/* OpenSSL libcrypto primitives */
pn_status_t pn_crypto_random_bytes(uint8_t *out, size_t len) {
  if (!out && len > 0) return PN_ERR_INVALID_ARG;
  if (len == 0) return PN_OK;
  if (!load_openssl()) return PN_ERR_TLS_UNAVAILABLE;
  if (len > (size_t)INT32_MAX) return PN_ERR_LIMIT_EXCEEDED;
  return OSSL_CALL(RAND_bytes)(out, (int)len) == 1 ? PN_OK : PN_ERR_TLS;
}

pn_status_t pn_crypto_sha1(const uint8_t *data, size_t len, uint8_t digest[20]) {
  if ((!data && len > 0) || !digest) return PN_ERR_INVALID_ARG;
  if (!load_openssl()) return PN_ERR_TLS_UNAVAILABLE;
  unsigned int dlen = 0;
  return OSSL_CALL(EVP_Digest)(data, len, digest, &dlen, OSSL_CALL(EVP_sha1)(), NULL) == 1
    ? PN_OK : PN_ERR_TLS;
}

pn_status_t pn_crypto_sha256(const uint8_t *data, size_t len, uint8_t digest[32]) {
  if ((!data && len > 0) || !digest) return PN_ERR_INVALID_ARG;
  if (!load_openssl()) return PN_ERR_TLS_UNAVAILABLE;
  unsigned int dlen = 0;
  return OSSL_CALL(EVP_Digest)(data, len, digest, &dlen, OSSL_CALL(EVP_sha256)(), NULL) == 1
    ? PN_OK : PN_ERR_TLS;
}

pn_status_t pn_crypto_sha256_file(const char *path, uint8_t digest[32], uint64_t *out_size, pn_error_t *err) {
  pn_err_clear(err);
  if (!path || !digest) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid sha256_file args");
  if (!load_openssl()) return pn_err_set(err, PN_ERR_TLS_UNAVAILABLE, "OpenSSL unavailable");

  FILE *fp = fopen(path, "rb");
  if (!fp) return pn_err_set(err, PN_ERR_IO, "cannot open '%s': %s", path, strerror(errno));

#ifdef POORIA_TLS_LINK_OPENSSL
  EVP_MD_CTX *mctx = EVP_MD_CTX_new();
  if (!mctx || EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1) {
    if (mctx) EVP_MD_CTX_free(mctx);
    fclose(fp);
    return pn_err_set(err, PN_ERR_TLS, "EVP_DigestInit_ex failed");
  }
  uint8_t buf[65536];
  uint64_t total = 0;
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
    total += n;
    if (EVP_DigestUpdate(mctx, buf, n) != 1) {
      EVP_MD_CTX_free(mctx);
      fclose(fp);
      return pn_err_set(err, PN_ERR_TLS, "EVP_DigestUpdate failed");
    }
  }
  if (ferror(fp)) {
    EVP_MD_CTX_free(mctx);
    fclose(fp);
    return pn_err_set(err, PN_ERR_IO, "read error on '%s'", path);
  }
  unsigned int dlen = 0;
  int ok = EVP_DigestFinal_ex(mctx, digest, &dlen);
  EVP_MD_CTX_free(mctx);
  fclose(fp);
  if (out_size) *out_size = total;
  return ok == 1 ? PN_OK : pn_err_set(err, PN_ERR_TLS, "EVP_DigestFinal_ex failed");
#else
  /* Resolve streaming EVP_MD_CTX functions from libcrypto for unbounded file sizes. */
  typedef void EVP_MD_CTX_T;
  EVP_MD_CTX_T *(*p_new)(void);
  void (*p_free)(EVP_MD_CTX_T *);
  int (*p_init)(EVP_MD_CTX_T *, const EVP_MD *, ENGINE *);
  int (*p_upd)(EVP_MD_CTX_T *, const void *, size_t);
  int (*p_fin)(EVP_MD_CTX_T *, unsigned char *, unsigned int *);
  *(void **)(&p_new)  = dlsym(g_ossl.libcrypto, "EVP_MD_CTX_new");
  *(void **)(&p_free) = dlsym(g_ossl.libcrypto, "EVP_MD_CTX_free");
  *(void **)(&p_init) = dlsym(g_ossl.libcrypto, "EVP_DigestInit_ex");
  *(void **)(&p_upd)  = dlsym(g_ossl.libcrypto, "EVP_DigestUpdate");
  *(void **)(&p_fin)  = dlsym(g_ossl.libcrypto, "EVP_DigestFinal_ex");
  if (!p_new || !p_free || !p_init || !p_upd || !p_fin) {
    fclose(fp);
    return pn_err_set(err, PN_ERR_TLS_UNAVAILABLE, "EVP_MD_CTX symbols missing");
  }
  EVP_MD_CTX_T *mctx = p_new();
  if (!mctx || p_init(mctx, g_ossl.EVP_sha256(), NULL) != 1) {
    if (mctx) p_free(mctx);
    fclose(fp);
    return pn_err_set(err, PN_ERR_TLS, "EVP_DigestInit_ex failed");
  }
  uint8_t buf[65536];
  uint64_t total = 0;
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
    total += n;
    if (p_upd(mctx, buf, n) != 1) {
      p_free(mctx);
      fclose(fp);
      return pn_err_set(err, PN_ERR_TLS, "EVP_DigestUpdate failed");
    }
  }
  if (ferror(fp)) {
    p_free(mctx);
    fclose(fp);
    return pn_err_set(err, PN_ERR_IO, "read error on '%s'", path);
  }
  unsigned int dlen = 0;
  int ok = p_fin(mctx, digest, &dlen);
  p_free(mctx);
  fclose(fp);
  if (out_size) *out_size = total;
  return ok == 1 ? PN_OK : pn_err_set(err, PN_ERR_TLS, "EVP_DigestFinal_ex failed");
#endif
}
