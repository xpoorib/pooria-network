#include "pooria_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
  printf(
    "poorianet %s — POORIA Network CLI\n\n"
    "Usage:\n"
    "  poorianet version\n"
    "  poorianet capabilities\n"
    "  poorianet dns <host> [port]\n"
    "  poorianet probe <host> <port> [--tls] [--ca <file>]\n"
    "  poorianet http-get <url> [--ca <file>] [--timeout <ms>]\n"
    "  poorianet ws-send <ws-url> <message> [--ca <file>]\n"
    "  poorianet sha256 <file>\n",
    POORIA_NET_VERSION_STR);
}

int main(int argc, char **argv) {
  if (argc < 2) { print_usage(); return 1; }
  const char *cmd = argv[1];
  pn_error_t err;

  if (strcmp(cmd, "version") == 0) {
    printf("pooria-network %s\n", POORIA_NET_VERSION_STR);
    return 0;
  }

  if (strcmp(cmd, "capabilities") == 0) {
    printf("{\"version\":\"%s\",\"tls_available\":%s,\"tls_backend\":\"%s\","
           "\"ipv4\":true,\"ipv6\":true,\"tcp\":true,\"udp\":true,"
           "\"http\":true,\"https\":%s,\"websocket\":true,\"wss\":%s,"
           "\"event_loop\":\"poll\",\"rpc\":\"json-rpc-2.0+binary\","
           "\"discovery\":\"udp-multicast-lan\",\"file_transfer\":\"chunked-sha256\","
           "\"multiplayer\":\"udp-seq-ack-rooms\",\"rate_limit\":\"token-bucket+sliding-window\"}\n",
           POORIA_NET_VERSION_STR,
           pn_tls_available() ? "true" : "false",
           pn_tls_backend_name(),
           pn_tls_available() ? "true" : "false",
           pn_tls_available() ? "true" : "false");
    return 0;
  }

  if (strcmp(cmd, "dns") == 0 && argc >= 3) {
    uint16_t port = (argc >= 4) ? (uint16_t)atoi(argv[3]) : 0;
    pn_dns_result_t res;
    pn_status_t st = pn_dns_resolve(argv[2], port, PN_FAMILY_ANY, SOCK_STREAM, &res, &err);
    if (st != PN_OK) { fprintf(stderr, "error: %s\n", err.message); return 1; }
    printf("{\"host\":\"%s\",\"elapsed_us\":%llu,\"addresses\":[",
           argv[2], (unsigned long long)res.elapsed_us);
    for (size_t i = 0; i < res.count; i++) {
      printf("%s{\"family\":\"%s\",\"ip\":\"%s\",\"port\":%u}",
             i ? "," : "",
             res.addrs[i].family == AF_INET6 ? "ipv6" : "ipv4",
             res.addrs[i].ip, (unsigned)res.addrs[i].pooriat);
    }
    printf("]}\n");
    pn_dns_result_free(&res);
    return 0;
  }

  if (strcmp(cmd, "probe") == 0 && argc >= 4) {
    bool use_tls = false;
    const char *ca = NULL;
    for (int i = 4; i < argc; i++) {
      if (strcmp(argv[i], "--tls") == 0) use_tls = true;
      else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca = argv[++i];
    }
    pn_probe_result_t pr;
    pn_status_t st = pn_diag_probe(argv[2], (uint16_t)atoi(argv[3]), use_tls, ca, 5000, &pr);
    pn_buf_t out;
    pn_buf_init(&out, 4096);
    pn_diag_probe_json(&pr, &out);
    printf("%s\n", out.data ? (const char *)out.data : "{}");
    pn_buf_free(&out);
    return st == PN_OK ? 0 : 1;
  }

  if (strcmp(cmd, "http-get") == 0 && argc >= 3) {
    pn_http_client_opts_t opts;
    pn_http_client_opts_default(&opts);
    for (int i = 3; i < argc; i++) {
      if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) opts.ca_file = argv[++i];
      else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) opts.timeout_ms = atoi(argv[++i]);
    }
    pn_http_resp_t resp;
    pn_http_resp_init(&resp);
    pn_status_t st = pn_http_get(argv[2], &opts, &resp, &err);
    if (st != PN_OK) {
      fprintf(stderr, "error: %s\n", err.message);
      pn_http_resp_free(&resp);
      return 1;
    }
    printf("HTTP %d %s (%zu bytes, %.2f ms)\n",
           resp.status, resp.reason, resp.body.len, (double)resp.total_us / 1000.0);
    if (resp.body.len > 0) fwrite(resp.body.data, 1, resp.body.len, stdout);
    printf("\n");
    pn_http_resp_free(&resp);
    return 0;
  }

  if (strcmp(cmd, "ws-send") == 0 && argc >= 4) {
    pn_ws_opts_t opts;
    pn_ws_opts_default(&opts);
    for (int i = 4; i < argc; i++) {
      if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) opts.ca_file = argv[++i];
    }
    pn_ws_conn_t *ws = NULL;
    pn_status_t st = pn_ws_connect(argv[2], &opts, &ws, &err);
    if (st != PN_OK) { fprintf(stderr, "error: %s\n", err.message); return 1; }
    st = pn_ws_send_text(ws, argv[3], strlen(argv[3]), 5000, &err);
    if (st == PN_OK) {
      pn_ws_opcode_t op;
      pn_buf_t rx;
      pn_buf_init(&rx, PN_MAX_WS_MSG_BYTES);
      if (pn_ws_recv(ws, &op, &rx, 3000, NULL, &err) == PN_OK && rx.len > 0) {
        fwrite(rx.data, 1, rx.len, stdout);
        printf("\n");
      }
      pn_buf_free(&rx);
    }
    pn_ws_send_close(ws, 1000, "bye", 1000);
    pn_ws_close(ws);
    return st == PN_OK ? 0 : 1;
  }

  if (strcmp(cmd, "sha256") == 0 && argc >= 3) {
    uint8_t digest[32];
    uint64_t sz = 0;
    pn_status_t st = pn_crypto_sha256_file(argv[2], digest, &sz, &err);
    if (st != PN_OK) { fprintf(stderr, "error: %s\n", err.message); return 1; }
    char hex[65];
    pn_hex_encode(digest, sizeof(digest), hex);
    printf("%s  %s (%llu bytes)\n", hex, argv[2], (unsigned long long)sz);
    return 0;
  }

  print_usage();
  return 1;
}
