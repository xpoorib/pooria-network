#include "pn_diag.h"
#include "pn_socket.h"
#include "pn_tls.h"
#include "pn_time.h"
#include "pn_json.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

void pn_diag_init(pn_diag_t *d) {
  if (!d) return;
  memset(d, 0, sizeof(*d));
  pthread_mutex_init(&d->mu, NULL);
  d->start_ms = pn_now_monotonic_ms();
}

void pn_diag_destroy(pn_diag_t *d) {
  if (d) pthread_mutex_destroy(&d->mu);
}

void pn_diag_reset(pn_diag_t *d) {
  if (!d) return;
  pthread_mutex_lock(&d->mu);
  memset(d->samples, 0, sizeof(d->samples));
  d->sample_count = 0;
  d->sample_pos = 0;
  d->has_prev = false;
  d->jitter_ema = 0.0;
  d->bytes_sent = 0;
  d->bytes_recv = 0;
  d->requests_total = 0;
  d->requests_failed = 0;
  d->dns_lookups = 0;
  d->tls_handshakes = 0;
  d->reconnects = 0;
  d->start_ms = pn_now_monotonic_ms();
  pthread_mutex_unlock(&d->mu);
}

void pn_diag_record_latency_ms(pn_diag_t *d, double ms) {
  if (!d || ms < 0.0) return;
  pthread_mutex_lock(&d->mu);
  d->samples[d->sample_pos] = ms;
  d->sample_pos = (d->sample_pos + 1) % PN_DIAG_SAMPLE_CAP;
  if (d->sample_count < PN_DIAG_SAMPLE_CAP) d->sample_count++;
  if (d->has_prev) {
    double diff = fabs(ms - d->prev_sample);
    d->jitter_ema += (diff - d->jitter_ema) / 16.0; /* RFC 3550 style */
  } else {
    d->has_prev = true;
  }
  d->prev_sample = ms;
  pthread_mutex_unlock(&d->mu);
}

void pn_diag_record_bytes(pn_diag_t *d, uint64_t sent, uint64_t recv) {
  if (!d) return;
  pthread_mutex_lock(&d->mu);
  d->bytes_sent += sent;
  d->bytes_recv += recv;
  pthread_mutex_unlock(&d->mu);
}

void pn_diag_record_request(pn_diag_t *d, bool failed) {
  if (!d) return;
  pthread_mutex_lock(&d->mu);
  d->requests_total++;
  if (failed) d->requests_failed++;
  pthread_mutex_unlock(&d->mu);
}

void pn_diag_record_dns(pn_diag_t *d) {
  if (!d) return;
  pthread_mutex_lock(&d->mu);
  d->dns_lookups++;
  pthread_mutex_unlock(&d->mu);
}

void pn_diag_record_tls(pn_diag_t *d) {
  if (!d) return;
  pthread_mutex_lock(&d->mu);
  d->tls_handshakes++;
  pthread_mutex_unlock(&d->mu);
}

void pn_diag_record_reconnect(pn_diag_t *d) {
  if (!d) return;
  pthread_mutex_lock(&d->mu);
  d->reconnects++;
  pthread_mutex_unlock(&d->mu);
}

static int cmp_double(const void *a, const void *b) {
  double da = *(const double *)a;
  double db = *(const double *)b;
  return (da > db) - (da < db);
}

pn_latency_stats_t pn_diag_latency(pn_diag_t *d) {
  pn_latency_stats_t st;
  memset(&st, 0, sizeof(st));
  if (!d) return st;

  double copy[PN_DIAG_SAMPLE_CAP];
  pthread_mutex_lock(&d->mu);
  size_t n = d->sample_count;
  for (size_t i = 0; i < n; i++) copy[i] = d->samples[i];
  st.jitter_ms = d->jitter_ema;
  pthread_mutex_unlock(&d->mu);

  if (n == 0) return st;
  qsort(copy, n, sizeof(double), cmp_double);
  double sum = 0.0;
  for (size_t i = 0; i < n; i++) sum += copy[i];
  st.count = n;
  st.min_ms = copy[0];
  st.max_ms = copy[n - 1];
  st.avg_ms = sum / (double)n;
  st.p50_ms = copy[(size_t)((n - 1) * 0.50)];
  st.p95_ms = copy[(size_t)((n - 1) * 0.95)];
  st.p99_ms = copy[(size_t)((n - 1) * 0.99)];
  return st;
}

pn_status_t pn_diag_report_json(pn_diag_t *d, pn_buf_t *out) {
  if (!d || !out) return PN_ERR_INVALID_ARG;
  pn_latency_stats_t lat = pn_diag_latency(d);
  pthread_mutex_lock(&d->mu);
  uint64_t up_ms = pn_now_monotonic_ms() - d->start_ms;
  uint64_t sent = d->bytes_sent;
  uint64_t recv = d->bytes_recv;
  uint64_t reqs = d->requests_total;
  uint64_t fails = d->requests_failed;
  uint64_t dns = d->dns_lookups;
  uint64_t tls = d->tls_handshakes;
  uint64_t reconns = d->reconnects;
  pthread_mutex_unlock(&d->mu);

  return pn_buf_appendf(out,
    "{\"uptime_ms\":%llu,\"requests_total\":%llu,\"requests_failed\":%llu,"
    "\"bytes_sent\":%llu,\"bytes_recv\":%llu,\"dns_lookups\":%llu,"
    "\"tls_handshakes\":%llu,\"reconnects\":%llu,"
    "\"latency\":{\"count\":%zu,\"min_ms\":%.3f,\"avg_ms\":%.3f,"
    "\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f,\"jitter_ms\":%.3f}}",
    (unsigned long long)up_ms, (unsigned long long)reqs, (unsigned long long)fails,
    (unsigned long long)sent, (unsigned long long)recv, (unsigned long long)dns,
    (unsigned long long)tls, (unsigned long long)reconns,
    lat.count, lat.min_ms, lat.avg_ms, lat.p50_ms, lat.p95_ms, lat.p99_ms, lat.max_ms, lat.jitter_ms);
}

pn_status_t pn_diag_probe(const char *host, uint16_t port, bool use_tls,
                          const char *ca_file, int32_t timeout_ms,
                          pn_probe_result_t *out) {
  if (!host || !out) return PN_ERR_INVALID_ARG;
  memset(out, 0, sizeof(*out));
  pn_strlcpy(out->host, host, sizeof(out->host));
  out->port = port;
  out->use_tls = use_tls;

  pn_sock_t sock = PN_INVALID_SOCK;
  pn_addr_t peer;
  pn_error_t err;
  pn_status_t st = pn_tcp_connect(host, port, PN_FAMILY_ANY, timeout_ms, NULL,
                                  &sock, &peer, &out->dns_us, &out->tcp_connect_us, &err);
  if (st != PN_OK) {
    pn_strlcpy(out->error, err.message, sizeof(out->error));
    return st;
  }
  pn_strlcpy(out->resolved_ip, peer.ip, sizeof(out->resolved_ip));

  if (use_tls) {
    pn_tls_config_t tcfg;
    pn_tls_config_default_client(&tcfg);
    tcfg.ca_file = ca_file;
    pn_tls_ctx_t *tctx = NULL;
    st = pn_tls_ctx_create(&tcfg, &tctx, &err);
    if (st != PN_OK) {
      pn_strlcpy(out->error, err.message, sizeof(out->error));
      pn_sock_close(&sock);
      return st;
    }
    pn_tls_conn_t *tc = NULL;
    st = pn_tls_connect(tctx, sock.fd, host, timeout_ms, NULL, &tc, &out->tls_handshake_us, &err);
    if (st != PN_OK) {
      pn_strlcpy(out->error, err.message, sizeof(out->error));
      pn_tls_ctx_free(tctx);
      pn_sock_close(&sock);
      return st;
    }
    pn_strlcpy(out->tls_version, pn_tls_version(tc), sizeof(out->tls_version));
    pn_strlcpy(out->tls_cipher, pn_tls_cipher(tc), sizeof(out->tls_cipher));
    out->tls_verified = pn_tls_peer_verified(tc);
    pn_tls_close(tc);
    pn_tls_ctx_free(tctx);
  }
  pn_sock_close(&sock);
  out->ok = true;
  return PN_OK;
}

pn_status_t pn_diag_probe_json(const pn_probe_result_t *p, pn_buf_t *out) {
  if (!p || !out) return PN_ERR_INVALID_ARG;
  pn_buf_append_str(out, "{\"host\":");
  pn_json_append_escaped_str(out, p->host, strlen(p->host));
  pn_buf_appendf(out, ",\"port\":%u,\"tls\":%s,\"ok\":%s,\"resolved_ip\":",
                 (unsigned)p->port, p->use_tls ? "true" : "false", p->ok ? "true" : "false");
  pn_json_append_escaped_str(out, p->resolved_ip, strlen(p->resolved_ip));
  pn_buf_appendf(out, ",\"dns_us\":%llu,\"tcp_connect_us\":%llu,\"tls_handshake_us\":%llu,"
                 "\"tls_verified\":%s,\"tls_version\":",
                 (unsigned long long)p->dns_us,
                 (unsigned long long)p->tcp_connect_us,
                 (unsigned long long)p->tls_handshake_us,
                 p->tls_verified ? "true" : "false");
  pn_json_append_escaped_str(out, p->tls_version, strlen(p->tls_version));
  pn_buf_append_str(out, ",\"tls_cipher\":");
  pn_json_append_escaped_str(out, p->tls_cipher, strlen(p->tls_cipher));
  pn_buf_append_str(out, ",\"error\":");
  pn_json_append_escaped_str(out, p->error, strlen(p->error));
  return pn_buf_append_byte(out, '}');
}
