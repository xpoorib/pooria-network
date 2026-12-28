/* POORIA Network example: framed TCP/TLS chat server. */
#include "pooria_net.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHAT_MSG_TYPE 1u

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) { (void)sig; g_stop = 1; }

static void on_connect(pn_msg_server_t *srv, pn_msg_session_t *sess, void *ud) {
  (void)ud;
  char msg[128];
  snprintf(msg, sizeof(msg), "[system] user-%u (%s) joined", sess->session_id, sess->client_ip);
  printf("%s\n", msg);
  pn_msg_server_broadcast(srv, CHAT_MSG_TYPE, (const uint8_t *)msg, strlen(msg), 0);
}

static void on_disconnect(pn_msg_server_t *srv, pn_msg_session_t *sess, void *ud) {
  (void)ud;
  char msg[128];
  snprintf(msg, sizeof(msg), "[system] user-%u left", sess->session_id);
  printf("%s\n", msg);
  pn_msg_server_broadcast(srv, CHAT_MSG_TYPE, (const uint8_t *)msg, strlen(msg), sess->session_id);
}

static void on_message(pn_msg_server_t *srv, pn_msg_session_t *sess,
                       uint8_t msg_type, const uint8_t *payload, size_t len, void *ud) {
  (void)ud;
  if (msg_type != CHAT_MSG_TYPE) return;
  char out[1024];
  size_t cpy = len > 900 ? 900 : len;
  int n = snprintf(out, sizeof(out), "[user-%u] %.*s", sess->session_id, (int)cpy, (const char *)payload);
  printf("%s\n", out);
  pn_msg_server_broadcast(srv, CHAT_MSG_TYPE, (const uint8_t *)out, (size_t)n, 0);
}

int main(int argc, char **argv) {
  uint16_t port = (argc >= 2) ? (uint16_t)atoi(argv[1]) : 9090;
  signal(SIGINT, on_sig);
  signal(SIGTERM, on_sig);

  pn_msg_server_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.host = "127.0.0.1";
  cfg.pooriat = port;
  cfg.max_conns = 64;
  cfg.max_per_ip = 8;
  cfg.max_msg_bytes = 64 * 1024;
  cfg.read_timeout_ms = 5000;
  cfg.on_connect = on_connect;
  cfg.on_disconnect = on_disconnect;
  cfg.on_message = on_message;

  pn_msg_server_t *srv = NULL;
  pn_error_t err;
  if (pn_msg_server_create(&cfg, &srv, &err) != PN_OK ||
      pn_msg_server_start(srv, &err) != PN_OK) {
    fprintf(stderr, "chat server error: %s\n", err.message);
    return 1;
  }
  printf("POORIA Chat Server listening on 127.0.0.1:%u (Ctrl+C to stop)\n", pn_msg_server_port(srv));
  fflush(stdout);
  while (!g_stop) pn_sleep_ms(100);
  pn_msg_server_destroy(srv);
  return 0;
}
