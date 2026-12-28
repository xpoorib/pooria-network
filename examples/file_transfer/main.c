/* POORIA Network example: safe chunked file transfer with SHA-256 verification. */
#include "pooria_net.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct {
  pn_sock_t server;
  const char *dest_dir;
  pn_ft_result_t result;
  pn_status_t status;
} recv_ctx_t;

static void *recv_thread(void *arg) {
  recv_ctx_t *ctx = (recv_ctx_t *)arg;
  pn_sock_t client = PN_INVALID_SOCK;
  pn_error_t err;
  ctx->status = pn_tcp_accept(&ctx->server, 5000, NULL, &client, NULL, &err);
  if (ctx->status == PN_OK) {
    char saved[512];
    ctx->status = pn_ft_recv_file(client.fd, NULL, ctx->dest_dir, 16 * 1024 * 1024,
                                  5000, NULL, NULL, NULL, saved, sizeof(saved),
                                  &ctx->result, &err);
    if (ctx->status == PN_OK) {
      printf("Received: %s (%llu bytes, sha256=%s)\n",
             saved, (unsigned long long)ctx->result.file_size, ctx->result.sha256_hex);
    } else {
      fprintf(stderr, "Receive failed: %s\n", err.message);
    }
    pn_sock_close(&client);
  }
  return NULL;
}

static void on_progress(uint64_t done, uint64_t total, void *ud) {
  (void)ud;
  printf("Progress: %llu / %llu bytes\n", (unsigned long long)done, (unsigned long long)total);
}

int main(void) {
  const char *src_path = "/tmp/pn_ft_example_src.bin";
  const char *dest_dir = "/tmp/pn_ft_example_dst";
  mkdir(dest_dir, 0700);

  FILE *fp = fopen(src_path, "wb");
  if (!fp) { perror("fopen"); return 1; }
  for (int i = 0; i < 4096; i++) fprintf(fp, "POORIA-NETWORK-CHUNK-%04d\n", i);
  fclose(fp);

  pn_sock_t srv = PN_INVALID_SOCK;
  pn_error_t err;
  if (pn_tcp_listen("127.0.0.1", 0, 4, PN_FAMILY_IPV4, false, &srv, &err) != PN_OK) {
    fprintf(stderr, "listen failed: %s\n", err.message);
    return 1;
  }
  pn_addr_t la;
  pn_sock_local_addr(&srv, &la, NULL);

  recv_ctx_t ctx = { srv, dest_dir, {0}, PN_OK };
  pthread_t th;
  pthread_create(&th, NULL, recv_thread, &ctx);

  pn_sock_t cli = PN_INVALID_SOCK;
  if (pn_tcp_connect("127.0.0.1", la.pooriat, PN_FAMILY_IPV4, 5000, NULL, &cli, NULL, NULL, NULL, &err) != PN_OK) {
    fprintf(stderr, "connect failed: %s\n", err.message);
    return 1;
  }

  pn_ft_result_t sres;
  pn_status_t st = pn_ft_send_file(cli.fd, NULL, src_path, "telemetry.bin",
                                   16 * 1024 * 1024, 0, 5000, NULL, on_progress, NULL, &sres, &err);
  pn_sock_close(&cli);
  pthread_join(th, NULL);
  pn_sock_close(&srv);

  if (st != PN_OK || ctx.status != PN_OK) {
    fprintf(stderr, "transfer failed: %s\n", err.message);
    return 1;
  }
  printf("Transfer complete! Integrity verified: %s\n",
         (sres.integrity_ok && ctx.result.integrity_ok) ? "OK" : "FAIL");
  return 0;
}
