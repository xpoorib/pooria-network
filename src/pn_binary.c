#include "pn_binary.h"

#include <string.h>

void pn_bin_writer_init(pn_bin_writer_t *w, size_t max_cap) {
  pn_buf_init(&w->buf, max_cap > 0 ? max_cap : PN_MAX_RPC_MSG_BYTES);
}

void pn_bin_writer_free(pn_bin_writer_t *w) { pn_buf_free(&w->buf); }
void pn_bin_writer_reset(pn_bin_writer_t *w) { pn_buf_clear(&w->buf); }

pn_status_t pn_bin_write_u8(pn_bin_writer_t *w, uint8_t v) {
  return pn_buf_append_byte(&w->buf, v);
}

pn_status_t pn_bin_write_u16(pn_bin_writer_t *w, uint16_t v) {
  uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)(v & 0xFFu) };
  return pn_buf_append(&w->buf, b, 2);
}

pn_status_t pn_bin_write_u32(pn_bin_writer_t *w, uint32_t v) {
  uint8_t b[4] = {
    (uint8_t)(v >> 24), (uint8_t)(v >> 16),
    (uint8_t)(v >> 8),  (uint8_t)(v & 0xFFu)
  };
  return pn_buf_append(&w->buf, b, 4);
}

pn_status_t pn_bin_write_u64(pn_bin_writer_t *w, uint64_t v) {
  uint8_t b[8] = {
    (uint8_t)(v >> 56), (uint8_t)(v >> 48), (uint8_t)(v >> 40), (uint8_t)(v >> 32),
    (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8),  (uint8_t)(v & 0xFFu)
  };
  return pn_buf_append(&w->buf, b, 8);
}

pn_status_t pn_bin_write_i32(pn_bin_writer_t *w, int32_t v) {
  return pn_bin_write_u32(w, (uint32_t)v);
}

pn_status_t pn_bin_write_i64(pn_bin_writer_t *w, int64_t v) {
  return pn_bin_write_u64(w, (uint64_t)v);
}

pn_status_t pn_bin_write_f32(pn_bin_writer_t *w, float v) {
  uint32_t bits = 0;
  memcpy(&bits, &v, sizeof(bits));
  return pn_bin_write_u32(w, bits);
}

pn_status_t pn_bin_write_f64(pn_bin_writer_t *w, double v) {
  uint64_t bits = 0;
  memcpy(&bits, &v, sizeof(bits));
  return pn_bin_write_u64(w, bits);
}

pn_status_t pn_bin_write_varint(pn_bin_writer_t *w, uint64_t v) {
  uint8_t tmp[10];
  size_t n = 0;
  while (v >= 0x80u) {
    tmp[n++] = (uint8_t)((v & 0x7Fu) | 0x80u);
    v >>= 7;
  }
  tmp[n++] = (uint8_t)v;
  return pn_buf_append(&w->buf, tmp, n);
}

pn_status_t pn_bin_write_bytes(pn_bin_writer_t *w, const uint8_t *data, size_t len) {
  pn_status_t st = pn_bin_write_varint(w, (uint64_t)len);
  if (st != PN_OK) return st;
  if (len == 0) return PN_OK;
  return pn_buf_append(&w->buf, data, len);
}

pn_status_t pn_bin_write_str(pn_bin_writer_t *w, const char *s, size_t len) {
  if (!pn_utf8_valid((const uint8_t *)s, len)) return PN_ERR_PROTOCOL;
  return pn_bin_write_bytes(w, (const uint8_t *)s, len);
}

void pn_bin_reader_init(pn_bin_reader_t *r, const uint8_t *data, size_t len) {
  r->data = data;
  r->len = len;
  r->pos = 0;
}

size_t pn_bin_reader_remaining(const pn_bin_reader_t *r) {
  return (r && r->pos <= r->len) ? (r->len - r->pos) : 0;
}

pn_status_t pn_bin_read_u8(pn_bin_reader_t *r, uint8_t *out) {
  if (!r || !out || pn_bin_reader_remaining(r) < 1) return PN_ERR_PROTOCOL;
  *out = r->data[r->pos++];
  return PN_OK;
}

pn_status_t pn_bin_read_u16(pn_bin_reader_t *r, uint16_t *out) {
  if (!r || !out || pn_bin_reader_remaining(r) < 2) return PN_ERR_PROTOCOL;
  const uint8_t *p = r->data + r->pos;
  *out = (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
  r->pos += 2;
  return PN_OK;
}

pn_status_t pn_bin_read_u32(pn_bin_reader_t *r, uint32_t *out) {
  if (!r || !out || pn_bin_reader_remaining(r) < 4) return PN_ERR_PROTOCOL;
  const uint8_t *p = r->data + r->pos;
  *out = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
  r->pos += 4;
  return PN_OK;
}

pn_status_t pn_bin_read_u64(pn_bin_reader_t *r, uint64_t *out) {
  if (!r || !out || pn_bin_reader_remaining(r) < 8) return PN_ERR_PROTOCOL;
  const uint8_t *p = r->data + r->pos;
  *out = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
         ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
         ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
         ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
  r->pos += 8;
  return PN_OK;
}

pn_status_t pn_bin_read_i32(pn_bin_reader_t *r, int32_t *out) {
  uint32_t v = 0;
  pn_status_t st = pn_bin_read_u32(r, &v);
  if (st == PN_OK) *out = (int32_t)v;
  return st;
}

pn_status_t pn_bin_read_i64(pn_bin_reader_t *r, int64_t *out) {
  uint64_t v = 0;
  pn_status_t st = pn_bin_read_u64(r, &v);
  if (st == PN_OK) *out = (int64_t)v;
  return st;
}

pn_status_t pn_bin_read_f32(pn_bin_reader_t *r, float *out) {
  uint32_t bits = 0;
  pn_status_t st = pn_bin_read_u32(r, &bits);
  if (st == PN_OK) memcpy(out, &bits, sizeof(*out));
  return st;
}

pn_status_t pn_bin_read_f64(pn_bin_reader_t *r, double *out) {
  uint64_t bits = 0;
  pn_status_t st = pn_bin_read_u64(r, &bits);
  if (st == PN_OK) memcpy(out, &bits, sizeof(*out));
  return st;
}

pn_status_t pn_bin_read_varint(pn_bin_reader_t *r, uint64_t *out) {
  if (!r || !out) return PN_ERR_INVALID_ARG;
  uint64_t res = 0;
  unsigned shift = 0;
  for (int i = 0; i < 10; i++) {
    if (r->pos >= r->len) return PN_ERR_PROTOCOL;
    uint8_t b = r->data[r->pos++];
    if (i == 9 && b > 1) return PN_ERR_OVERFLOW;
    res |= (uint64_t)(b & 0x7Fu) << shift;
    if ((b & 0x80u) == 0) {
      *out = res;
      return PN_OK;
    }
    shift += 7;
  }
  return PN_ERR_PROTOCOL;
}

pn_status_t pn_bin_read_bytes(pn_bin_reader_t *r, const uint8_t **out, size_t *out_len, size_t max_len) {
  uint64_t n = 0;
  pn_status_t st = pn_bin_read_varint(r, &n);
  if (st != PN_OK) return st;
  if (n > (uint64_t)max_len) return PN_ERR_LIMIT_EXCEEDED;
  if (n > (uint64_t)pn_bin_reader_remaining(r)) return PN_ERR_PROTOCOL;
  *out = r->data + r->pos;
  *out_len = (size_t)n;
  r->pos += (size_t)n;
  return PN_OK;
}

pn_status_t pn_bin_read_str(pn_bin_reader_t *r, const char **out, size_t *out_len, size_t max_len) {
  const uint8_t *p = NULL;
  size_t n = 0;
  pn_status_t st = pn_bin_read_bytes(r, &p, &n, max_len);
  if (st != PN_OK) return st;
  if (!pn_utf8_valid(p, n)) return PN_ERR_PROTOCOL;
  *out = (const char *)p;
  *out_len = n;
  return PN_OK;
}

pn_status_t pn_bin_frame_encode(uint8_t msg_type, uint16_t flags,
                                const uint8_t *payload, size_t payload_len,
                                size_t max_payload_len, pn_buf_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out || (payload_len > 0 && !payload)) {
    return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid frame argument");
  }
  if (max_payload_len == 0) max_payload_len = PN_MAX_RPC_MSG_BYTES;
  if (payload_len > max_payload_len || payload_len > UINT32_MAX) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "frame payload %zu exceeds limit %zu", payload_len, max_payload_len);
  }
  uint8_t hdr[PN_BIN_HEADER_LEN];
  hdr[0] = PN_BIN_MAGIC_0;
  hdr[1] = PN_BIN_MAGIC_1;
  hdr[2] = PN_BIN_MAGIC_2;
  hdr[3] = PN_BIN_MAGIC_3;
  hdr[4] = PN_BIN_VERSION;
  hdr[5] = msg_type;
  hdr[6] = (uint8_t)(flags >> 8);
  hdr[7] = (uint8_t)(flags & 0xFFu);
  uint32_t plen = (uint32_t)payload_len;
  hdr[8]  = (uint8_t)(plen >> 24);
  hdr[9]  = (uint8_t)(plen >> 16);
  hdr[10] = (uint8_t)(plen >> 8);
  hdr[11] = (uint8_t)(plen & 0xFFu);

  uint32_t crc = pn_crc32_update(0u, hdr, sizeof(hdr));
  if (payload_len > 0) crc = pn_crc32_update(crc, payload, payload_len);
  uint8_t trl[4] = {
    (uint8_t)(crc >> 24), (uint8_t)(crc >> 16),
    (uint8_t)(crc >> 8),  (uint8_t)(crc & 0xFFu)
  };

  pn_status_t st = pn_buf_reserve(out, PN_BIN_OVERHEAD + payload_len);
  if (st != PN_OK) return pn_err_set(err, st, "frame reserve failed");
  pn_buf_append(out, hdr, sizeof(hdr));
  if (payload_len > 0) pn_buf_append(out, payload, payload_len);
  pn_buf_append(out, trl, sizeof(trl));
  return PN_OK;
}

pn_status_t pn_bin_frame_decode(const uint8_t *data, size_t len, size_t max_payload_len,
                                pn_bin_frame_t *out, pn_error_t *err) {
  pn_err_clear(err);
  if (!data || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null frame input");
  if (len < PN_BIN_HEADER_LEN) return PN_ERR_WOULDBLOCK;

  if (data[0] != PN_BIN_MAGIC_0 || data[1] != PN_BIN_MAGIC_1 ||
      data[2] != PN_BIN_MAGIC_2 || data[3] != PN_BIN_MAGIC_3) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "bad frame magic");
  }
  uint8_t ver = data[4];
  if (ver != PN_BIN_VERSION) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "unsupported frame version %u", ver);
  }
  uint32_t plen = ((uint32_t)data[8] << 24) | ((uint32_t)data[9] << 16) |
                  ((uint32_t)data[10] << 8) | (uint32_t)data[11];
  if (max_payload_len == 0) max_payload_len = PN_MAX_RPC_MSG_BYTES;
  if ((size_t)plen > max_payload_len) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "frame payload %u exceeds limit %zu", plen, max_payload_len);
  }
  size_t total = PN_BIN_OVERHEAD + (size_t)plen;
  if (len < total) return PN_ERR_WOULDBLOCK;

  uint32_t expected_crc = pn_crc32(data, PN_BIN_HEADER_LEN + (size_t)plen);
  const uint8_t *t = data + PN_BIN_HEADER_LEN + (size_t)plen;
  uint32_t got_crc = ((uint32_t)t[0] << 24) | ((uint32_t)t[1] << 16) |
                     ((uint32_t)t[2] << 8)  | (uint32_t)t[3];
  if (expected_crc != got_crc) {
    return pn_err_set(err, PN_ERR_INTEGRITY, "frame CRC-32 mismatch");
  }

  out->version = ver;
  out->msg_type = data[5];
  out->flags = (uint16_t)(((uint16_t)data[6] << 8) | (uint16_t)data[7]);
  out->payload = data + PN_BIN_HEADER_LEN;
  out->payload_len = (size_t)plen;
  out->total_len = total;
  return PN_OK;
}
