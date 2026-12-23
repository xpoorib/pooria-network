#include "pn_discovery.h"
#include "pn_json.h"
#include "pn_time.h"

#include <stdio.h>
#include <string.h>

void pn_discovery_cache_init(pn_discovery_cache_t *c) {
  if (c) memset(c, 0, sizeof(*c));
}

pn_status_t pn_discovery_cache_upsert(pn_discovery_cache_t *c, const pn_service_record_t *rec) {
  if (!c || !rec || !rec->service_type[0] || !rec->instance_name[0]) return PN_ERR_INVALID_ARG;
  uint64_t now = rec->last_seen_ms ? rec->last_seen_ms : pn_now_monotonic_ms();
  for (size_t i = 0; i < c->count; i++) {
    if (strcmp(c->records[i].service_type, rec->service_type) == 0 &&
        strcmp(c->records[i].instance_name, rec->instance_name) == 0) {
      c->records[i] = *rec;
      c->records[i].last_seen_ms = now;
      return PN_OK;
    }
  }
  if (c->count >= PN_DISCOVERY_MAX_SERVICES) return PN_ERR_FULL;
  c->records[c->count] = *rec;
  c->records[c->count].last_seen_ms = now;
  c->count++;
  return PN_OK;
}

size_t pn_discovery_cache_expire(pn_discovery_cache_t *c, uint64_t now_ms) {
  if (!c) return 0;
  size_t removed = 0;
  size_t w = 0;
  for (size_t i = 0; i < c->count; i++) {
    uint32_t ttl = c->records[i].ttl_ms ? c->records[i].ttl_ms : 15000U;
    if (now_ms > c->records[i].last_seen_ms &&
        now_ms - c->records[i].last_seen_ms > ttl) {
      removed++;
    } else {
      c->records[w++] = c->records[i];
    }
  }
  c->count = w;
  return removed;
}

size_t pn_discovery_cache_find(const pn_discovery_cache_t *c, const char *service_type,
                               pn_service_record_t *out, size_t max_out) {
  if (!c || !out || max_out == 0) return 0;
  size_t found = 0;
  for (size_t i = 0; i < c->count && found < max_out; i++) {
    if (!service_type || !*service_type || strcmp(c->records[i].service_type, service_type) == 0) {
      out[found++] = c->records[i];
    }
  }
  return found;
}

pn_status_t pn_discovery_encode_announce(const pn_service_record_t *rec,
                                         char *buf, size_t bufsz, size_t *out_len) {
  if (!rec || !buf || bufsz == 0) return PN_ERR_INVALID_ARG;
  pn_buf_t b;
  pn_buf_init(&b, 1200);
  pn_buf_append_str(&b, "{\"proto\":\"pooria-disc-v1\",\"kind\":\"announce\",\"service\":");
  pn_json_append_escaped_str(&b, rec->service_type, strlen(rec->service_type));
  pn_buf_append_str(&b, ",\"name\":");
  pn_json_append_escaped_str(&b, rec->instance_name, strlen(rec->instance_name));
  pn_buf_appendf(&b, ",\"port\":%u,\"ttl_ms\":%u,\"meta\":",
                 (unsigned)rec->port, rec->ttl_ms ? rec->ttl_ms : 15000U);
  pn_json_append_escaped_str(&b, rec->metadata, strlen(rec->metadata));
  pn_buf_append_byte(&b, '}');
  if (b.len >= bufsz) {
    pn_buf_free(&b);
    return PN_ERR_LIMIT_EXCEEDED;
  }
  memcpy(buf, b.data, b.len + 1);
  if (out_len) *out_len = b.len;
  pn_buf_free(&b);
  return PN_OK;
}

pn_status_t pn_discovery_encode_query(const char *service_type,
                                      char *buf, size_t bufsz, size_t *out_len) {
  if (!buf || bufsz == 0) return PN_ERR_INVALID_ARG;
  pn_buf_t b;
  pn_buf_init(&b, 512);
  pn_buf_append_str(&b, "{\"proto\":\"pooria-disc-v1\",\"kind\":\"query\",\"service\":");
  const char *svc = service_type ? service_type : "";
  pn_json_append_escaped_str(&b, svc, strlen(svc));
  pn_buf_append_byte(&b, '}');
  if (b.len >= bufsz) {
    pn_buf_free(&b);
    return PN_ERR_LIMIT_EXCEEDED;
  }
  memcpy(buf, b.data, b.len + 1);
  if (out_len) *out_len = b.len;
  pn_buf_free(&b);
  return PN_OK;
}

pn_status_t pn_discovery_parse_packet(const char *data, size_t len,
                                      const char *sender_ip,
                                      char *out_kind, size_t kind_sz,
                                      pn_service_record_t *out_rec,
                                      pn_error_t *err) {
  pn_err_clear(err);
  if (!data || len == 0 || len > 1400 || !out_rec) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid discovery packet size");
  }
  pn_json_t *obj = NULL;
  pn_status_t st = pn_json_parse(data, len, 8, &obj, err);
  if (st != PN_OK) return st;

  const char *proto = pn_json_get_str(obj, "proto", "");
  const char *kind = pn_json_get_str(obj, "kind", "");
  if (strcmp(proto, "pooria-disc-v1") != 0 ||
      (strcmp(kind, "announce") != 0 && strcmp(kind, "query") != 0)) {
    pn_json_free(obj);
    return pn_err_set(err, PN_ERR_PROTOCOL, "unrecognized discovery beacon");
  }
  if (out_kind && kind_sz > 0) pn_strlcpy(out_kind, kind, kind_sz);

  memset(out_rec, 0, sizeof(*out_rec));
  pn_strlcpy(out_rec->service_type, pn_json_get_str(obj, "service", ""), sizeof(out_rec->service_type));
  pn_strlcpy(out_rec->instance_name, pn_json_get_str(obj, "name", ""), sizeof(out_rec->instance_name));
  pn_strlcpy(out_rec->metadata, pn_json_get_str(obj, "meta", ""), sizeof(out_rec->metadata));
  pn_strlcpy(out_rec->host_ip, sender_ip ? sender_ip : "", sizeof(out_rec->host_ip));
  int64_t port = pn_json_get_int(obj, "port", 0);
  if (port < 0 || port > 65535) {
    pn_json_free(obj);
    return pn_err_set(err, PN_ERR_PROTOCOL, "invalid port in discovery beacon");
  }
  out_rec->port = (uint16_t)port;
  int64_t ttl = pn_json_get_int(obj, "ttl_ms", 15000);
  out_rec->ttl_ms = (ttl > 0 && ttl <= 300000) ? (uint32_t)ttl : 15000U;
  out_rec->last_seen_ms = pn_now_monotonic_ms();
  pn_json_free(obj);
  return PN_OK;
}

pn_status_t pn_discovery_announce(const pn_sock_t *sock, const pn_addr_t *target,
                                  const pn_service_record_t *rec, pn_error_t *err) {
  char buf[1200];
  size_t len = 0;
  pn_status_t st = pn_discovery_encode_announce(rec, buf, sizeof(buf), &len);
  if (st != PN_OK) return pn_err_set(err, st, "failed to encode discovery announce");
  return pn_udp_sendto(sock, target, (const uint8_t *)buf, len, err);
}

pn_status_t pn_discovery_query(const pn_sock_t *sock, const pn_addr_t *target,
                               const char *service_type, pn_error_t *err) {
  char buf[512];
  size_t len = 0;
  pn_status_t st = pn_discovery_encode_query(service_type, buf, sizeof(buf), &len);
  if (st != PN_OK) return pn_err_set(err, st, "failed to encode discovery query");
  return pn_udp_sendto(sock, target, (const uint8_t *)buf, len, err);
}

pn_status_t pn_discovery_listen_once(const pn_sock_t *sock, int32_t timeout_ms,
                                     pn_discovery_cache_t *cache,
                                     const pn_service_record_t *reply_self,
                                     pn_error_t *err) {
  uint8_t buf[1500];
  size_t n = 0;
  pn_addr_t src;
  pn_status_t st = pn_udp_recvfrom(sock, buf, sizeof(buf), timeout_ms, NULL, &n, &src, err);
  if (st != PN_OK) return st;

  char kind[16] = {0};
  pn_service_record_t rec;
  st = pn_discovery_parse_packet((const char *)buf, n, src.ip, kind, sizeof(kind), &rec, err);
  if (st != PN_OK) return st;

  if (strcmp(kind, "announce") == 0 && cache) {
    return pn_discovery_cache_upsert(cache, &rec);
  }
  if (strcmp(kind, "query") == 0 && reply_self) {
    if (!rec.service_type[0] || strcmp(rec.service_type, reply_self->service_type) == 0) {
      return pn_discovery_announce(sock, &src, reply_self, err);
    }
  }
  return PN_OK;
}
