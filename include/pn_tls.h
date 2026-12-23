#ifndef POORIA_NET_TLS_H
#define POORIA_NET_TLS_H

#include "pn_types.h"
#include "pn_socket.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Established cryptographic library backend: OpenSSL 3.x (libssl / libcrypto).
 * No custom cryptographic algorithms are implemented.
 * Secure defaults:
 *  - Minimum TLS 1.2 (TLS 1.3 enabled when supported).
 *  - Peer certificate verification ON by default.
 *  - Hostname / IP SAN verification ON by default for clients.
 *  - System default trust store loaded automatically when ca_file/ca_path are NULL.
 */

typedef struct pn_tls_ctx pn_tls_ctx_t;
typedef struct pn_tls_conn pn_tls_conn_t;

typedef struct {
  bool is_server;
  bool verify_peer;          /* default: true */
  bool require_client_cert;  /* server-only mTLS */
  bool insecure_skip_verify; /* explicit opt-in ONLY; overrides verify_peer for dev/test */
  const char *ca_file;       /* optional PEM CA bundle path */
  const char *ca_path;       /* optional PEM CA directory path */
  const char *cert_file;     /* server cert chain (or client mTLS cert) */
  const char *key_file;      /* private key PEM matching cert_file */
  const char *alpn;          /* optional comma-separated ALPN list, e.g. "h2,http/1.1" */
  uint16_t min_version;      /* 0 -> TLS 1.2 (0x0303); 0x0304 -> TLS 1.3 */
} pn_tls_config_t;

void pn_tls_config_default_client(pn_tls_config_t *cfg);
void pn_tls_config_default_server(pn_tls_config_t *cfg, const char *cert_file, const char *key_file);

bool pn_tls_available(void);
const char *pn_tls_backend_name(void);

pn_status_t pn_tls_ctx_create(const pn_tls_config_t *cfg, pn_tls_ctx_t **out, pn_error_t *err);
void pn_tls_ctx_free(pn_tls_ctx_t *ctx);

/* Perform TLS client handshake on an already-connected TCP socket. */
pn_status_t pn_tls_connect(pn_tls_ctx_t *ctx, int fd, const char *server_name,
                           int32_t timeout_ms, const pn_cancel_t *cancel,
                           pn_tls_conn_t **out, uint64_t *out_handshake_us,
                           pn_error_t *err);

/* Perform TLS server handshake on an already-accepted TCP socket. */
pn_status_t pn_tls_accept(pn_tls_ctx_t *ctx, int fd,
                          int32_t timeout_ms, const pn_cancel_t *cancel,
                          pn_tls_conn_t **out, pn_error_t *err);

pn_status_t pn_tls_read(pn_tls_conn_t *conn, uint8_t *buf, size_t max_len,
                        int32_t timeout_ms, const pn_cancel_t *cancel,
                        size_t *out_n, pn_error_t *err);
pn_status_t pn_tls_write_all(pn_tls_conn_t *conn, const uint8_t *data, size_t len,
                             int32_t timeout_ms, const pn_cancel_t *cancel,
                             size_t *out_sent, pn_error_t *err);
size_t pn_tls_pending(const pn_tls_conn_t *conn);
void pn_tls_close(pn_tls_conn_t *conn); /* sends close_notify and frees (does NOT close fd) */

/* Diagnostics metadata */
const char *pn_tls_version(const pn_tls_conn_t *conn);
const char *pn_tls_cipher(const pn_tls_conn_t *conn);
bool pn_tls_peer_verified(const pn_tls_conn_t *conn);
pn_status_t pn_tls_alpn_selected(const pn_tls_conn_t *conn, char *buf, size_t bufsz);

/* Established cryptographic primitives backed by OpenSSL libcrypto (no custom crypto). */
pn_status_t pn_crypto_random_bytes(uint8_t *out, size_t len);
pn_status_t pn_crypto_sha1(const uint8_t *data, size_t len, uint8_t digest[20]);
pn_status_t pn_crypto_sha256(const uint8_t *data, size_t len, uint8_t digest[32]);
pn_status_t pn_crypto_sha256_file(const char *path, uint8_t digest[32], uint64_t *out_size, pn_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_TLS_H */
