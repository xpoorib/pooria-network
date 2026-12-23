#ifndef POORIA_NET_DISCOVERY_H
#define POORIA_NET_DISCOVERY_H

#include "pn_types.h"
#include "pn_socket.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Zero-infrastructure LAN service discovery using UDP multicast/broadcast beacons.
 * NOTE: Works strictly on the local LAN/subnet (or loopback in local testing).
 * Cross-NAT / internet-wide discovery requires an externally hosted registry or relay.
 */

#define PN_DISCOVERY_MCAST_IP   "239.255.77.77"
#define PN_DISCOVERY_DEFAULT_PORT 47777
#define PN_DISCOVERY_MAX_SERVICES 64

typedef struct {
  char service_type[64];  /* e.g. "_pooria-game._udp" */
  char instance_name[64]; /* e.g. "MatchServer-1" */
  char host_ip[64];
  uint16_t port;
  char metadata[256];     /* optional compact JSON metadata */
  uint32_t ttl_ms;
  uint64_t last_seen_ms;
} pn_service_record_t;

typedef struct {
  pn_service_record_t records[PN_DISCOVERY_MAX_SERVICES];
  size_t count;
} pn_discovery_cache_t;

void pn_discovery_cache_init(pn_discovery_cache_t *c);
pn_status_t pn_discovery_cache_upsert(pn_discovery_cache_t *c, const pn_service_record_t *rec);
size_t pn_discovery_cache_expire(pn_discovery_cache_t *c, uint64_t now_ms);
size_t pn_discovery_cache_find(const pn_discovery_cache_t *c, const char *service_type,
                               pn_service_record_t *out, size_t max_out);

/* Wire format helpers (JSON beacon validated for size & fields). */
pn_status_t pn_discovery_encode_announce(const pn_service_record_t *rec,
                                         char *buf, size_t bufsz, size_t *out_len);
pn_status_t pn_discovery_encode_query(const char *service_type,
                                      char *buf, size_t bufsz, size_t *out_len);
pn_status_t pn_discovery_parse_packet(const char *data, size_t len,
                                      const char *sender_ip,
                                      char *out_kind, size_t kind_sz,
                                      pn_service_record_t *out_rec,
                                      pn_error_t *err);

/* UDP multicast/loopback announce & discover helpers. */
pn_status_t pn_discovery_announce(const pn_sock_t *sock, const pn_addr_t *target,
                                  const pn_service_record_t *rec, pn_error_t *err);
pn_status_t pn_discovery_query(const pn_sock_t *sock, const pn_addr_t *target,
                               const char *service_type, pn_error_t *err);
pn_status_t pn_discovery_listen_once(const pn_sock_t *sock, int32_t timeout_ms,
                                     pn_discovery_cache_t *cache,
                                     const pn_service_record_t *reply_self,
                                     pn_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_DISCOVERY_H */
