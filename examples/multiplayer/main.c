/* POORIA Network example: local authoritative UDP multiplayer server + simulated clients. */
#include "pooria_net.h"

#include <stdio.h>
#include <string.h>

int main(void) {
  pn_error_t err;
  pn_sock_t server = PN_INVALID_SOCK, c1 = PN_INVALID_SOCK, c2 = PN_INVALID_SOCK;
  if (pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &server, &err) != PN_OK ||
      pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &c1, &err) != PN_OK ||
      pn_udp_bind("127.0.0.1", 0, PN_FAMILY_IPV4, false, &c2, &err) != PN_OK) {
    fprintf(stderr, "UDP bind failed: %s\n", err.message);
    return 1;
  }
  pn_addr_t srv_addr, a1, a2;
  pn_sock_local_addr(&server, &srv_addr, NULL);
  pn_sock_local_addr(&c1, &a1, NULL);
  pn_sock_local_addr(&c2, &a2, NULL);

  pn_mp_lobby_t lobby;
  pn_mp_lobby_init(&lobby);
  pn_mp_room_t *room = pn_mp_create_room(&lobby, "Arena-1", 4);
  pn_mp_player_t *p1 = pn_mp_join_room(&lobby, room->room_id, "Ada", &a1, pn_now_monotonic_ms());
  pn_mp_player_t *p2 = pn_mp_join_room(&lobby, room->room_id, "Grace", &a2, pn_now_monotonic_ms());

  /* Fixed 60 Hz simulation clock */
  pn_mp_clock_t clock;
  pn_mp_clock_init(&clock, 60, pn_now_monotonic_us());

  for (uint32_t tick = 1; tick <= 3; tick++) {
    const char *in1 = "move:right";
    pn_mp_packet_t pkt = {
      .type = PN_MP_PKT_INPUT, .flags = 1,
      .seq = pn_mp_link_next_seq(&p1->link),
      .ack = p1->link.remote_seq, .ack_bits = p1->link.recv_bits,
      .tick = tick, .payload = (const uint8_t *)in1, .payload_len = strlen(in1)
    };
    uint8_t wire[256];
    size_t wlen = 0;
    pn_mp_encode(&pkt, wire, sizeof(wire), &wlen, &err);
    pn_udp_sendto(&c1, &srv_addr, wire, wlen, &err);

    uint8_t rx[256];
    size_t rlen = 0;
    pn_addr_t src;
    if (pn_udp_recvfrom(&server, rx, sizeof(rx), 1000, NULL, &rlen, &src, &err) == PN_OK) {
      pn_mp_packet_t dec;
      if (pn_mp_decode(rx, rlen, &dec, &err) == PN_OK) {
        bool is_new = pn_mp_link_on_recv(&p1->link, dec.seq, dec.ack, dec.ack_bits);
        p1->x += 1.0f;
        printf("tick=%u player=%s seq=%u new=%s pos=(%.1f,%.1f)\n",
               dec.tick, p1->name, dec.seq, is_new ? "yes" : "no", p1->x, p1->y);
      }
    }

    /* Broadcast snapshot to players */
    char snap[128];
    int sn = snprintf(snap, sizeof(snap), "p1=%.1f,p2=%.1f", p1->x, p2->x);
    pn_mp_packet_t spkt = {
      .type = PN_MP_PKT_SNAPSHOT, .flags = 0,
      .seq = tick, .ack = p1->link.remote_seq, .ack_bits = p1->link.recv_bits,
      .tick = tick, .payload = (const uint8_t *)snap, .payload_len = (size_t)sn
    };
    pn_mp_encode(&spkt, wire, sizeof(wire), &wlen, &err);
    pn_udp_sendto(&server, &a2, wire, wlen, &err);
  }

  printf("Room '%s' active players: %zu\n", room->name, pn_mp_room_player_count(room));
  pn_sock_close(&c1);
  pn_sock_close(&c2);
  pn_sock_close(&server);
  return 0;
}
