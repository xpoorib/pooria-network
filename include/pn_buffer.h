#ifndef POORIA_NET_BUFFER_H
#define POORIA_NET_BUFFER_H

#include "pn_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Growable byte buffer with hard max_cap protection against unbounded allocation. */
typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
  size_t max_cap;
} pn_buf_t;

void pn_buf_init(pn_buf_t *b, size_t max_cap);
void pn_buf_free(pn_buf_t *b);
void pn_buf_clear(pn_buf_t *b);
pn_status_t pn_buf_reserve(pn_buf_t *b, size_t additional);
pn_status_t pn_buf_append(pn_buf_t *b, const void *src, size_t n);
pn_status_t pn_buf_append_byte(pn_buf_t *b, uint8_t byte);
pn_status_t pn_buf_append_str(pn_buf_t *b, const char *s);
pn_status_t pn_buf_appendf(pn_buf_t *b, const char *fmt, ...);
void pn_buf_consume(pn_buf_t *b, size_t n);
/* Ensures trailing NUL byte (not counted in len). */
pn_status_t pn_buf_cstr(pn_buf_t *b);

/* Fixed-capacity circular byte buffer (used by streaming & framing). */
typedef struct {
  uint8_t *data;
  size_t cap;
  size_t head;
  size_t tail;
  size_t len;
} pn_ring_t;

pn_status_t pn_ring_init(pn_ring_t *r, size_t cap);
void pn_ring_free(pn_ring_t *r);
void pn_ring_clear(pn_ring_t *r);
size_t pn_ring_avail(const pn_ring_t *r);
size_t pn_ring_space(const pn_ring_t *r);
size_t pn_ring_write(pn_ring_t *r, const uint8_t *src, size_t n);
size_t pn_ring_read(pn_ring_t *r, uint8_t *dst, size_t n);
size_t pn_ring_peek(const pn_ring_t *r, uint8_t *dst, size_t n);

/* Non-cryptographic IEEE 802.3 CRC-32 checksum (matches POORIA Binary.crc32). */
uint32_t pn_crc32(const uint8_t *data, size_t len);
uint32_t pn_crc32_update(uint32_t crc, const uint8_t *data, size_t len);

/* Strict UTF-8 validator (rejects overlongs, surrogates, > U+10FFFF). */
bool pn_utf8_valid(const uint8_t *data, size_t len);

/* Lowercase hex encoding/decoding. */
void pn_hex_encode(const uint8_t *src, size_t len, char *dst);
pn_status_t pn_hex_decode(const char *hex, size_t hex_len, uint8_t *dst, size_t *out_len, size_t max_out);

/* RFC 4648 Base64 encoding/decoding (strict). */
pn_status_t pn_base64_encode(const uint8_t *src, size_t len, char *dst, size_t dst_cap, size_t *out_len);
pn_status_t pn_base64_decode(const char *src, size_t len, uint8_t *dst, size_t dst_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_BUFFER_H */
