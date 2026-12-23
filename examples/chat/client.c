/* POORIA Network example: framed TCP chat client. */
#include "pooria_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHAT_MSG_TYPE 1u

int main(int argc, char **argv) {
  const char *host = (argc >= 2) ? argv[1] : "127.0.0.1";
  uint16_t port = (argc >= 3) ? (uint16_t)atoi(argv[2]) : 9090;
  const char *message = (argc >= 4) ? argv[3] : "hello from POORIA Network!";

  pn_sock_t sock = PN_INVALID_SOCK;
  pn_error_t err;
  if (pn_tcp_connect(host, port, PN_FAMILY_ANY, 5000, NULL, &sock, NULL, NULL, NULL, &err) != PN_OK) {
    fprintf(stderr, "connect failed: %s\n", err.message);
    return 1;
  }
  if (pn_msg_send(sock.fd, NULL, CHAT_MSG_TYPE,
                  (const uint8_t *)message, strlen(message), 65536, 5000, &err) != PN_OK) {
    fprintf(stderr, "send failed: %s\n", err.message);
    pn_sock_close(&sock);
    return 1;
  }

  pn_buf_t rx;
  pn_buf_init(&rx, 65536);
  for (int i = 0; i < 2; i++) {
    uint8_t t = 0;
    if (pn_msg_recv(sock.fd, NULL, &t, &rx, 65536, 1000, NULL, &err) == PN_OK) {
      printf("%s\n", rx.data ? (const char *)rx.data : "");
    }
  }
  pn_buf_free(&rx);
  pn_sock_close(&sock);
  return 0;
}
