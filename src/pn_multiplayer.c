#include "pn_multiplayer.h"
#include "pn_time.h"

#include <math.h>
#include <string.h>

bool pn_mp_seq_greater(uint16_t s1, uint16_t s2) {
  return ((s1 > s2) && ((uint16_t)(s1 - s2) <= 32768u)) ||
         ((s1 < s2) && ((uint16_t)(s2 - s1) > 32768u));
}

void pn_mp_link_init(pn_mp_link_t *link) {
  if (link) memset(link, 0, sizeof(*link));
}

uint16_t pn_mp_link_next_seq(pn_mp_link_t *link) {
  link->packets_sent++;
  return ++link->local_seq;
}

bool pn_mp_link_on_recv(pn_mp_link_t *link, uint16_t seq, uint16_t ack, uint32_t ack_bits) {
  (void)ack;
  (void)ack_bits;
  if (!link) return false;
  link->packets_recv++;
  if (!link->has_remote) {
    link->has_remote = true;
    link->remote_seq = seq;
    link->recv_bits = 0;
    return true;
  }
  if (seq == link->remote_seq) return false; /* duplicate */
  if (pn_mp_seq_greater(seq, link->remote_seq)) {
    uint16_t diff = (uint16_t)(seq - link->remote_seq);
    if (diff <= 32u) {
      if (diff > 1u) link->packets_lost_est += (uint64_t)(diff - 1u);
      link->recv_bits = (diff == 32u) ? 0u : (link->recv_bits << diff);
      link->recv_bits |= (1u << (diff - 1u));
    } else {
      link->packets_lost_est += (uint64_t)(diff - 1u);
      link->recv_bits = 0u;
    }
    link->remote_seq = seq;
    return true;
  }
  uint16_t older = (uint16_t)(link->remote_seq - seq);
  if (older >= 1u && older <= 32u) {
    uint32_t bit = 1u << (older - 1u);
    if (link->recv_bits & bit) return false; /* duplicate */
    link->recv_bits |= bit;
    if (link->packets_lost_est > 0) link->packets_lost_est--;
    return true;
  }
  return false; /* too old */
}

void pn_mp_link_update_rtt(pn_mp_link_t *link, double rtt_ms) {
  if (!link || rtt_ms < 0.0) return;
  if (link->srtt_ms == 0.0) {
    link->srtt_ms = rtt_ms;
    link->jitter_ms = 0.0;
  } else {
    double diff = fabs(rtt_ms - link->srtt_ms);
    link->srtt_ms = link->srtt_ms * 0.875 + rtt_ms * 0.125;
    link->jitter_ms = link->jitter_ms * 0.9375 + diff * 0.0625;
  }
}

pn_status_t pn_mp_encode(const pn_mp_packet_t *pkt, uint8_t *buf, size_t bufsz,
                         size_t *out_len, pn_error_t *err) {
  pn_err_clear(err);
  if (!pkt || !buf || (pkt->payload_len > 0 && !pkt->payload)) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid multiplayer packet");
  }
  if (pkt->payload_len > PN_MP_MAX_PAYLOAD) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "payload exceeds MTU-safe limit %u", PN_MP_MAX_PAYLOAD);
  }
  size_t need = PN_MP_HEADER_LEN + pkt->payload_len;
  if (need > bufsz) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "buffer too small");

  buf[0]  = (uint8_t)(PN_MP_MAGIC >> 8);
  buf[1]  = (uint8_t)(PN_MP_MAGIC & 0xFFu);
  buf[2]  = pkt->type;
  buf[3]  = pkt->flags;
  buf[4]  = (uint8_t)(pkt->seq >> 8);
  buf[5]  = (uint8_t)(pkt->seq & 0xFFu);
  buf[6]  = (uint8_t)(pkt->ack >> 8);
  buf[7]  = (uint8_t)(pkt->ack & 0xFFu);
  buf[8]  = (uint8_t)(pkt->ack_bits >> 24);
  buf[9]  = (uint8_t)(pkt->ack_bits >> 16);
  buf[10] = (uint8_t)(pkt->ack_bits >> 8);
  buf[11] = (uint8_t)(pkt->ack_bits & 0xFFu);
  buf[12] = (uint8_t)(pkt->tick >> 24);
  buf[13] = (uint8_t)(pkt->tick >> 16);
  buf[14] = (uint8_t)(pkt->tick >> 8);
  buf[15] = (uint8_t)(pkt->tick & 0xFFu);
  if (pkt->payload_len > 0) memcpy(buf + PN_MP_HEADER_LEN, pkt->payload, pkt->payload_len);
  if (out_len) *out_len = need;
  return PN_OK;
}

pn_status_t pn_mp_decode(const uint8_t *buf, size_t len, pn_mp_packet_t *out,
                         pn_error_t *err) {
  pn_err_clear(err);
  if (!buf || !out || len < PN_MP_HEADER_LEN) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "truncated multiplayer packet");
  }
  uint16_t magic = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
  if (magic != PN_MP_MAGIC) return pn_err_set(err, PN_ERR_PROTOCOL, "bad multiplayer magic");
  size_t plen = len - PN_MP_HEADER_LEN;
  if (plen > PN_MP_MAX_PAYLOAD) return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "multiplayer payload too large");

  out->type = buf[2];
  out->flags = buf[3];
  out->seq = (uint16_t)(((uint16_t)buf[4] << 8) | buf[5]);
  out->ack = (uint16_t)(((uint16_t)buf[6] << 8) | buf[7]);
  out->ack_bits = ((uint32_t)buf[8] << 24) | ((uint32_t)buf[9] << 16) |
                  ((uint32_t)buf[10] << 8) | buf[11];
  out->tick = ((uint32_t)buf[12] << 24) | ((uint32_t)buf[13] << 16) |
              ((uint32_t)buf[14] << 8) | buf[15];
  out->payload = (plen > 0) ? (buf + PN_MP_HEADER_LEN) : NULL;
  out->payload_len = plen;
  return PN_OK;
}

void pn_mp_lobby_init(pn_mp_lobby_t *l) {
  if (!l) return;
  memset(l, 0, sizeof(*l));
  l->next_room_id = 1;
  l->next_player_id = 1;
}

pn_mp_room_t *pn_mp_create_room(pn_mp_lobby_t *l, const char *name, uint32_t max_players) {
  if (!l) return NULL;
  for (size_t i = 0; i < PN_MP_MAX_ROOMS; i++) {
    if (!l->rooms[i].active) {
      pn_mp_room_t *r = &l->rooms[i];
      memset(r, 0, sizeof(*r));
      r->active = true;
      r->room_id = l->next_room_id++;
      pn_strlcpy(r->name, name ? name : "room", sizeof(r->name));
      r->max_players = (max_players > 0 && max_players <= PN_MP_MAX_PLAYERS) ? max_players : 8;
      return r;
    }
  }
  return NULL;
}

pn_mp_player_t *pn_mp_join_room(pn_mp_lobby_t *l, uint32_t room_id, const char *name,
                                const pn_addr_t *addr, uint64_t now_ms) {
  if (!l || !addr) return NULL;
  pn_mp_room_t *r = NULL;
  for (size_t i = 0; i < PN_MP_MAX_ROOMS; i++) {
    if (l->rooms[i].active && l->rooms[i].room_id == room_id) { r = &l->rooms[i]; break; }
  }
  if (!r) return NULL;
  if (pn_mp_room_player_count(r) >= r->max_players) return NULL;

  for (size_t i = 0; i < PN_MP_MAX_PLAYERS; i++) {
    if (!r->players[i].active) {
      pn_mp_player_t *p = &r->players[i];
      memset(p, 0, sizeof(*p));
      p->active = true;
      p->player_id = l->next_player_id++;
      pn_strlcpy(p->name, name ? name : "player", sizeof(p->name));
      p->addr = *addr;
      p->last_seen_ms = now_ms ? now_ms : pn_now_monotonic_ms();
      pn_mp_link_init(&p->link);
      return p;
    }
  }
  return NULL;
}

void pn_mp_leave_room(pn_mp_room_t *room, uint32_t player_id) {
  if (!room) return;
  for (size_t i = 0; i < PN_MP_MAX_PLAYERS; i++) {
    if (room->players[i].active && room->players[i].player_id == player_id) {
      room->players[i].active = false;
      return;
    }
  }
}

size_t pn_mp_reap_stale(pn_mp_room_t *room, uint64_t now_ms, uint32_t timeout_ms) {
  if (!room) return 0;
  size_t reaped = 0;
  for (size_t i = 0; i < PN_MP_MAX_PLAYERS; i++) {
    if (room->players[i].active && now_ms > room->players[i].last_seen_ms &&
        now_ms - room->players[i].last_seen_ms > timeout_ms) {
      room->players[i].active = false;
      reaped++;
    }
  }
  return reaped;
}

size_t pn_mp_room_player_count(const pn_mp_room_t *room) {
  if (!room) return 0;
  size_t c = 0;
  for (size_t i = 0; i < PN_MP_MAX_PLAYERS; i++) if (room->players[i].active) c++;
  return c;
}

void pn_mp_clock_init(pn_mp_clock_t *c, uint32_t tick_rate_hz, uint64_t now_us) {
  if (!c) return;
  memset(c, 0, sizeof(*c));
  c->tick_rate_hz = tick_rate_hz > 0 ? tick_rate_hz : 60U;
  c->step_us = 1000000ULL / (uint64_t)c->tick_rate_hz;
  c->last_us = now_us;
}

uint32_t pn_mp_clock_advance(pn_mp_clock_t *c, uint64_t now_us, uint32_t max_steps) {
  if (!c || c->step_us == 0 || now_us <= c->last_us) return 0;
  c->accum_us += (now_us - c->last_us);
  c->last_us = now_us;
  uint32_t steps = 0;
  while (c->accum_us >= c->step_us && steps < (max_steps ? max_steps : 5U)) {
    c->accum_us -= c->step_us;
    c->current_tick++;
    steps++;
  }
  if (c->accum_us > c->step_us * 4) c->accum_us = 0; /* spiral-of-death guard */
  return steps;
}
