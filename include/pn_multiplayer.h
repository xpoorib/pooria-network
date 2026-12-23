#ifndef POORIA_NET_MULTIPLAYER_H
#define POORIA_NET_MULTIPLAYER_H

#include "pn_types.h"
#include "pn_socket.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Multiplayer networking primitives (LAN / authoritative server).
 * Designed for direct use by POORIA Game (C17 + raylib + Box2D) and local testing.
 * NOTE: NAT traversal (STUN/TURN/ICE), global matchmaking, and WAN relays
 * require externally hosted servers; see docs/EXTERNAL_INFRASTRUCTURE.md.
 */

#define PN_MP_MAGIC          0x504Du /* 'PM' */
#define PN_MP_HEADER_LEN     16u
#define PN_MP_MAX_PLAYERS    64
#define PN_MP_MAX_ROOMS      16
#define PN_MP_MAX_PAYLOAD    1200u   /* MTU-safe */

typedef enum {
  PN_MP_PKT_JOIN       = 1,
  PN_MP_PKT_JOIN_ACK   = 2,
  PN_MP_PKT_LEAVE      = 3,
  PN_MP_PKT_INPUT      = 4,
  PN_MP_PKT_SNAPSHOT   = 5,
  PN_MP_PKT_PING       = 6,
  PN_MP_PKT_PONG       = 7,
  PN_MP_PKT_CHAT       = 8
} pn_mp_pkt_type_t;

typedef struct {
  uint8_t type;
  uint8_t flags;       /* bit 0 = reliable */
  uint16_t seq;
  uint16_t ack;
  uint32_t ack_bits;   /* bit i corresponds to (ack - 1 - i) */
  uint32_t tick;
  const uint8_t *payload;
  size_t payload_len;
} pn_mp_packet_t;

/* Sequence arithmetic (RFC 1982 wrap-around safe for uint16_t). */
bool pn_mp_seq_greater(uint16_t s1, uint16_t s2);

/* Connection sequence/ack tracker + RTT/jitter estimator. */
typedef struct {
  uint16_t local_seq;
  uint16_t remote_seq;
  bool has_remote;
  uint32_t recv_bits;
  double srtt_ms;
  double jitter_ms;
  uint64_t packets_sent;
  uint64_t packets_recv;
  uint64_t packets_lost_est;
} pn_mp_link_t;

void pn_mp_link_init(pn_mp_link_t *link);
uint16_t pn_mp_link_next_seq(pn_mp_link_t *link);
/* Records an incoming sequence number; returns true if new (not duplicate). */
bool pn_mp_link_on_recv(pn_mp_link_t *link, uint16_t seq, uint16_t ack, uint32_t ack_bits);
void pn_mp_link_update_rtt(pn_mp_link_t *link, double rtt_ms);

/* Encode/decode UDP multiplayer packet header + payload. */
pn_status_t pn_mp_encode(const pn_mp_packet_t *pkt, uint8_t *buf, size_t bufsz,
                         size_t *out_len, pn_error_t *err);
pn_status_t pn_mp_decode(const uint8_t *buf, size_t len, pn_mp_packet_t *out,
                         pn_error_t *err);

/* Room / lobby manager (host-authoritative). */
typedef struct {
  bool active;
  uint32_t player_id;
  char name[32];
  pn_addr_t addr;
  uint64_t last_seen_ms;
  uint32_t last_input_tick;
  float x, y, vx, vy;
  pn_mp_link_t link;
} pn_mp_player_t;

typedef struct {
  bool active;
  uint32_t room_id;
  char name[32];
  uint32_t max_players;
  uint32_t tick;
  pn_mp_player_t players[PN_MP_MAX_PLAYERS];
} pn_mp_room_t;

typedef struct {
  pn_mp_room_t rooms[PN_MP_MAX_ROOMS];
  uint32_t next_room_id;
  uint32_t next_player_id;
} pn_mp_lobby_t;

void pn_mp_lobby_init(pn_mp_lobby_t *l);
pn_mp_room_t *pn_mp_create_room(pn_mp_lobby_t *l, const char *name, uint32_t max_players);
pn_mp_player_t *pn_mp_join_room(pn_mp_lobby_t *l, uint32_t room_id, const char *name,
                                const pn_addr_t *addr, uint64_t now_ms);
void pn_mp_leave_room(pn_mp_room_t *room, uint32_t player_id);
size_t pn_mp_reap_stale(pn_mp_room_t *room, uint64_t now_ms, uint32_t timeout_ms);
size_t pn_mp_room_player_count(const pn_mp_room_t *room);

/* Fixed-rate simulation tick helper. */
typedef struct {
  uint32_t tick_rate_hz;
  uint64_t step_us;
  uint64_t last_us;
  uint64_t accum_us;
  uint32_t current_tick;
} pn_mp_clock_t;

void pn_mp_clock_init(pn_mp_clock_t *c, uint32_t tick_rate_hz, uint64_t now_us);
uint32_t pn_mp_clock_advance(pn_mp_clock_t *c, uint64_t now_us, uint32_t max_steps);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_MULTIPLAYER_H */
