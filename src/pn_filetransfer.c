#include "pn_filetransfer.h"
#include "pn_binary.h"
#include "pn_json.h"
#include "pn_server.h"
#include "pn_time.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
  FT_META  = 0x20,
  FT_CHUNK = 0x21,
  FT_DONE  = 0x22,
  FT_ACK   = 0x23
};

pn_status_t pn_ft_validate_name(const char *name, pn_error_t *err) {
  pn_err_clear(err);
  if (!name || !*name) return pn_err_set(err, PN_ERR_PATH, "empty filename");
  size_t len = strlen(name);
  if (len > 180) return pn_err_set(err, PN_ERR_PATH, "filename too long");
  if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
    return pn_err_set(err, PN_ERR_PATH, "relative traversal filename rejected");
  }
  if (strstr(name, "..") != NULL) {
    return pn_err_set(err, PN_ERR_PATH, "path traversal '..' rejected");
  }
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c == '/' || c == '\\' || c < 0x20u || c == 0x7Fu || c == ':') {
      return pn_err_set(err, PN_ERR_PATH, "disallowed character in filename");
    }
  }
  return PN_OK;
}

pn_status_t pn_ft_safe_join(const char *base_dir, const char *name,
                            char *out_path, size_t out_sz, pn_error_t *err) {
  pn_status_t st = pn_ft_validate_name(name, err);
  if (st != PN_OK) return st;
  if (!base_dir || !*base_dir || !out_path || out_sz == 0) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid base directory");
  }
  size_t blen = strlen(base_dir);
  bool has_slash = (base_dir[blen - 1] == '/');
  int n = snprintf(out_path, out_sz, "%s%s%s", base_dir, has_slash ? "" : "/", name);
  if (n <= 0 || (size_t)n >= out_sz) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "destination path too long");
  }
  return PN_OK;
}

pn_status_t pn_ft_send_file(int fd, pn_tls_conn_t *tls,
                            const char *local_path, const char *remote_name,
                            uint64_t max_bytes, uint64_t resume_offset,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            pn_ft_progress_cb on_progress, void *userdata,
                            pn_ft_result_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (out) memset(out, 0, sizeof(*out));
  if (!local_path || !remote_name) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid send_file args");
  pn_status_t st = pn_ft_validate_name(remote_name, err);
  if (st != PN_OK) return st;
  if (max_bytes == 0) max_bytes = PN_MAX_FILE_BYTES;

  uint8_t digest[32];
  uint64_t file_size = 0;
  st = pn_crypto_sha256_file(local_path, digest, &file_size, err);
  if (st != PN_OK) return st;
  if (file_size > max_bytes) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "file exceeds max_bytes limit");
  }
  if (resume_offset > file_size) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "resume_offset exceeds file size");
  }

  char sha_hex[65];
  pn_hex_encode(digest, sizeof(digest), sha_hex);

  FILE *fp = fopen(local_path, "rb");
  if (!fp) return pn_err_set(err, PN_ERR_IO, "cannot open '%s': %s", local_path, strerror(errno));
  if (resume_offset > 0 && fseek(fp, (long)resume_offset, SEEK_SET) != 0) {
    fclose(fp);
    return pn_err_set(err, PN_ERR_IO, "fseek failed");
  }

  uint64_t t0 = pn_now_monotonic_ms();
  pn_buf_t meta;
  pn_buf_init(&meta, 2048);
  pn_buf_append_str(&meta, "{\"name\":");
  pn_json_append_escaped_str(&meta, remote_name, strlen(remote_name));
  pn_buf_appendf(&meta, ",\"size\":%llu,\"offset\":%llu,\"sha256\":\"%s\"}",
                 (unsigned long long)file_size, (unsigned long long)resume_offset, sha_hex);

  st = pn_msg_send(fd, tls, FT_META, meta.data, meta.len, PN_MAX_RPC_MSG_BYTES, timeout_ms, err);
  pn_buf_free(&meta);
  if (st != PN_OK) { fclose(fp); return st; }

  uint8_t *chunk = (uint8_t *)malloc(PN_FT_CHUNK_SIZE);
  if (!chunk) { fclose(fp); return pn_err_set(err, PN_ERR_NOMEM, "out of memory"); }

  uint64_t sent = 0;
  while (resume_offset + sent < file_size) {
    if (pn_cancel_is_set(cancel)) { st = pn_err_set(err, PN_ERR_CANCELLED, "transfer cancelled"); break; }
    size_t n = fread(chunk, 1, PN_FT_CHUNK_SIZE, fp);
    if (n == 0) {
      if (ferror(fp)) st = pn_err_set(err, PN_ERR_IO, "read error");
      break;
    }
    st = pn_msg_send(fd, tls, FT_CHUNK, chunk, n, PN_FT_CHUNK_SIZE + 1024, timeout_ms, err);
    if (st != PN_OK) break;
    sent += n;
    if (on_progress) on_progress(resume_offset + sent, file_size, userdata);
  }
  free(chunk);
  fclose(fp);
  if (st != PN_OK) return st;

  st = pn_msg_send(fd, tls, FT_DONE, (const uint8_t *)sha_hex, 64, 1024, timeout_ms, err);
  if (st != PN_OK) return st;

  uint8_t mtype = 0;
  pn_buf_t ack;
  pn_buf_init(&ack, 4096);
  st = pn_msg_recv(fd, tls, &mtype, &ack, 4096, timeout_ms, cancel, err);
  bool ok = false;
  if (st == PN_OK && mtype == FT_ACK) {
    pn_json_t *obj = NULL;
    if (pn_json_parse((const char *)ack.data, ack.len, 8, &obj, NULL) == PN_OK) {
      ok = pn_json_get_bool(obj, "ok", false);
      pn_json_free(obj);
    }
  }
  pn_buf_free(&ack);
  if (st != PN_OK) return st;
  if (!ok) return pn_err_set(err, PN_ERR_INTEGRITY, "receiver rejected file integrity");

  if (out) {
    out->file_size = file_size;
    out->transferred = sent;
    out->offset = resume_offset;
    pn_strlcpy(out->sha256_hex, sha_hex, sizeof(out->sha256_hex));
    out->integrity_ok = ok;
    out->elapsed_ms = pn_now_monotonic_ms() - t0;
  }
  return PN_OK;
}

pn_status_t pn_ft_recv_file(int fd, pn_tls_conn_t *tls,
                            const char *dest_dir, uint64_t max_bytes,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            pn_ft_progress_cb on_progress, void *userdata,
                            char *out_saved_path, size_t path_sz,
                            pn_ft_result_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (out) memset(out, 0, sizeof(*out));
  if (!dest_dir || !*dest_dir) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid dest_dir");
  if (max_bytes == 0) max_bytes = PN_MAX_FILE_BYTES;

  uint64_t t0 = pn_now_monotonic_ms();
  uint8_t mtype = 0;
  pn_buf_t meta;
  pn_buf_init(&meta, 4096);
  pn_status_t st = pn_msg_recv(fd, tls, &mtype, &meta, 4096, timeout_ms, cancel, err);
  if (st != PN_OK || mtype != FT_META) {
    pn_buf_free(&meta);
    return st != PN_OK ? st : pn_err_set(err, PN_ERR_PROTOCOL, "expected file metadata frame");
  }

  pn_json_t *obj = NULL;
  st = pn_json_parse((const char *)meta.data, meta.len, 8, &obj, err);
  pn_buf_free(&meta);
  if (st != PN_OK) return st;

  const char *name = pn_json_get_str(obj, "name", NULL);
  int64_t fsize = pn_json_get_int(obj, "size", -1);
  int64_t offset = pn_json_get_int(obj, "offset", 0);
  char expected_sha[65] = {0};
  pn_strlcpy(expected_sha, pn_json_get_str(obj, "sha256", ""), sizeof(expected_sha));

  char final_path[1024];
  st = pn_ft_safe_join(dest_dir, name, final_path, sizeof(final_path), err);
  pn_json_free(obj);
  if (st != PN_OK) return st;
  if (fsize < 0 || (uint64_t)fsize > max_bytes || offset < 0 || offset > fsize) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "file size/offset out of bounds");
  }

  uint8_t rbytes[4] = {0};
  (void)pn_crypto_random_bytes(rbytes, sizeof(rbytes));
  char rhex[9];
  pn_hex_encode(rbytes, sizeof(rbytes), rhex);
  char tmp_path[1100];
  snprintf(tmp_path, sizeof(tmp_path), "%s.part.%s", final_path, rhex);

  FILE *fp = NULL;
  if (offset > 0) {
    /* Resume from existing final_path prefix if present */
    FILE *existing = fopen(final_path, "rb");
    if (!existing) return pn_err_set(err, PN_ERR_NOT_FOUND, "resume target missing");
    fp = fopen(tmp_path, "wb");
    if (!fp) { fclose(existing); return pn_err_set(err, PN_ERR_IO, "cannot create temp file"); }
    uint8_t cbuf[16384];
    uint64_t rem = (uint64_t)offset;
    while (rem > 0) {
      size_t ask = rem < sizeof(cbuf) ? (size_t)rem : sizeof(cbuf);
      size_t n = fread(cbuf, 1, ask, existing);
      if (n == 0) break;
      fwrite(cbuf, 1, n, fp);
      rem -= n;
    }
    fclose(existing);
    if (rem != 0) {
      fclose(fp);
      unlink(tmp_path);
      return pn_err_set(err, PN_ERR_IO, "resume prefix shorter than offset");
    }
  } else {
    fp = fopen(tmp_path, "wb");
    if (!fp) return pn_err_set(err, PN_ERR_IO, "cannot create temp file: %s", strerror(errno));
  }

  pn_buf_t chunk;
  pn_buf_init(&chunk, PN_FT_CHUNK_SIZE + 4096);
  uint64_t received = 0;

  for (;;) {
    st = pn_msg_recv(fd, tls, &mtype, &chunk, PN_FT_CHUNK_SIZE + 4096, timeout_ms, cancel, err);
    if (st != PN_OK) break;
    if (mtype == FT_DONE) break;
    if (mtype != FT_CHUNK) {
      st = pn_err_set(err, PN_ERR_PROTOCOL, "unexpected frame type %u", mtype);
      break;
    }
    if ((uint64_t)offset + received + chunk.len > (uint64_t)fsize) {
      st = pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "received more bytes than declared size");
      break;
    }
    if (chunk.len > 0 && fwrite(chunk.data, 1, chunk.len, fp) != chunk.len) {
      st = pn_err_set(err, PN_ERR_IO, "disk write error");
      break;
    }
    received += chunk.len;
    if (on_progress) on_progress((uint64_t)offset + received, (uint64_t)fsize, userdata);
  }
  pn_buf_free(&chunk);
  fflush(fp);
  fclose(fp);

  if (st != PN_OK || (uint64_t)offset + received != (uint64_t)fsize) {
    unlink(tmp_path);
    return st != PN_OK ? st : pn_err_set(err, PN_ERR_INTEGRITY, "incomplete file transfer");
  }

  uint8_t digest[32];
  uint64_t actual_sz = 0;
  st = pn_crypto_sha256_file(tmp_path, digest, &actual_sz, err);
  char actual_hex[65] = {0};
  if (st == PN_OK) pn_hex_encode(digest, sizeof(digest), actual_hex);

  bool ok = (st == PN_OK && actual_sz == (uint64_t)fsize &&
             pn_strcasecmp(actual_hex, expected_sha) == 0);
  if (!ok) {
    unlink(tmp_path);
    const char *nack = "{\"ok\":false,\"error\":\"sha256 mismatch\"}";
    (void)pn_msg_send(fd, tls, FT_ACK, (const uint8_t *)nack, strlen(nack), 1024, timeout_ms, NULL);
    return pn_err_set(err, PN_ERR_INTEGRITY, "SHA-256 verification failed");
  }

  if (rename(tmp_path, final_path) != 0) {
    unlink(tmp_path);
    return pn_err_set(err, PN_ERR_IO, "atomic rename failed: %s", strerror(errno));
  }

  const char *ack = "{\"ok\":true}";
  (void)pn_msg_send(fd, tls, FT_ACK, (const uint8_t *)ack, strlen(ack), 1024, timeout_ms, NULL);

  if (out_saved_path && path_sz > 0) pn_strlcpy(out_saved_path, final_path, path_sz);
  if (out) {
    out->file_size = (uint64_t)fsize;
    out->transferred = received;
    out->offset = (uint64_t)offset;
    pn_strlcpy(out->sha256_hex, actual_hex, sizeof(out->sha256_hex));
    out->integrity_ok = true;
    out->elapsed_ms = pn_now_monotonic_ms() - t0;
  }
  return PN_OK;
}
