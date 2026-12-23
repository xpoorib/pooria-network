#ifndef POORIA_NET_DIAG_H
#define POORIA_NET_DIAG_H

#include "pn_types.h"
#include "pn_buffer.h"
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PN_DIAG_SAMPLE_CAP 256

typedef struct {
  double min_ms;
  double max_ms;
  double avg_ms;
  double p50_ms;
  double p95_ms;
  double p99_ms;
  double jitter_ms;
  size_t count;
} pn_latency_stats_t;

typedef struct {
  pthread_mutex_t mu;
  double samples[PN_DIAG_SAMPLE_CAP];
  size_t sample_count;
  size_t sample_pos;
  double prev_sample;
  bool has_prev;
  double jitter_ema;
  uint64_t bytes_sent;
  uint64_t bytes_recv;
  uint64_t requests_total;
  uint64_t requests_failed;
  uint64_t dns_lookups;
  uint64_t tls_handshakes;
  uint64_t reconnects;
  uint64_t start_ms;
} pn_diag_t;

void pn_diag_init(pn_diag_t *d);
void pn_diag_destroy(pn_diag_t *d);
void pn_diag_reset(pn_diag_t *d);

void pn_diag_record_latency_ms(pn_diag_t *d, double ms);
void pn_diag_record_bytes(pn_diag_t *d, uint64_t sent, uint64_t recv);
void pn_diag_record_request(pn_diag_t *d, bool failed);
void pn_diag_record_dns(pn_diag_t *d);
void pn_diag_record_tls(pn_diag_t *d);
void pn_diag_record_reconnect(pn_diag_t *d);

pn_latency_stats_t pn_diag_latency(pn_diag_t *d);
pn_status_t pn_diag_report_json(pn_diag_t *d, pn_buf_t *out);

/* One-shot probe: DNS + TCP connect (+ optional TLS handshake) timing report. */
typedef struct {
  char host[PN_MAX_HOST_LEN + 1];
  uint16_t port;
  bool use_tls;
  bool ok;
  char resolved_ip[64];
  uint64_t dns_us;
  uint64_t tcp_connect_us;
  uint64_t tls_handshake_us;
  char tls_version[32];
  char tls_cipher[64];
  bool tls_verified;
  char error[PN_MAX_ERR_LEN];
} pn_probe_result_t;

pn_status_t pn_diag_probe(const char *host, uint16_t port, bool use_tls,
                          const char *ca_file, int32_t timeout_ms,
                          pn_probe_result_t *out);
pn_status_t pn_diag_probe_json(const pn_probe_result_t *p, pn_buf_t *out);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_DIAG_H */
