#ifndef POORIA_NET_BINARY_H
#define POORIA_NET_BINARY_H

#include "pn_types.h"
#include "pn_buffer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Big-endian network byte order binary codec with strict bounds checks.
 * Framed packet format (pn_bin_frame_*):
 *   [4B magic 'P','N','E','T'][1B version=1][1B type][2B flags][4B payload_len][payload][4B crc32]
 */
#define PN_BIN_MAGIC_0      0x50u /* 'P' */
#define PN_BIN_MAGIC_1      0x4Eu /* 'N' */
#define PN_BIN_MAGIC_2      0x45u /* 'E' */
#define PN_BIN_MAGIC_3      0x54u /* 'T' */
#define PN_BIN_VERSION      1u
#define PN_BIN_HEADER_LEN   12u
#define PN_BIN_TRAILER_LEN  4u
#define PN_BIN_OVERHEAD     (PN_BIN_HEADER_LEN + PN_BIN_TRAILER_LEN)

typedef struct {
  pn_buf_t buf;
} pn_bin_writer_t;

typedef struct {
  const uint8_t *data;
  size_t len;
  size_t pos;
} pn_bin_reader_t;

void pn_bin_writer_init(pn_bin_writer_t *w, size_t max_cap);
void pn_bin_writer_free(pn_bin_writer_t *w);
void pn_bin_writer_reset(pn_bin_writer_t *w);

pn_status_t pn_bin_write_u8(pn_bin_writer_t *w, uint8_t v);
pn_status_t pn_bin_write_u16(pn_bin_writer_t *w, uint16_t v);
pn_status_t pn_bin_write_u32(pn_bin_writer_t *w, uint32_t v);
pn_status_t pn_bin_write_u64(pn_bin_writer_t *w, uint64_t v);
pn_status_t pn_bin_write_i32(pn_bin_writer_t *w, int32_t v);
pn_status_t pn_bin_write_i64(pn_bin_writer_t *w, int64_t v);
pn_status_t pn_bin_write_f32(pn_bin_writer_t *w, float v);
pn_status_t pn_bin_write_f64(pn_bin_writer_t *w, double v);
pn_status_t pn_bin_write_varint(pn_bin_writer_t *w, uint64_t v);
pn_status_t pn_bin_write_bytes(pn_bin_writer_t *w, const uint8_t *data, size_t len);
pn_status_t pn_bin_write_str(pn_bin_writer_t *w, const char *s, size_t len);

void pn_bin_reader_init(pn_bin_reader_t *r, const uint8_t *data, size_t len);
size_t pn_bin_reader_remaining(const pn_bin_reader_t *r);

pn_status_t pn_bin_read_u8(pn_bin_reader_t *r, uint8_t *out);
pn_status_t pn_bin_read_u16(pn_bin_reader_t *r, uint16_t *out);
pn_status_t pn_bin_read_u32(pn_bin_reader_t *r, uint32_t *out);
pn_status_t pn_bin_read_u64(pn_bin_reader_t *r, uint64_t *out);
pn_status_t pn_bin_read_i32(pn_bin_reader_t *r, int32_t *out);
pn_status_t pn_bin_read_i64(pn_bin_reader_t *r, int64_t *out);
pn_status_t pn_bin_read_f32(pn_bin_reader_t *r, float *out);
pn_status_t pn_bin_read_f64(pn_bin_reader_t *r, double *out);
pn_status_t pn_bin_read_varint(pn_bin_reader_t *r, uint64_t *out);
pn_status_t pn_bin_read_bytes(pn_bin_reader_t *r, const uint8_t **out, size_t *out_len, size_t max_len);
pn_status_t pn_bin_read_str(pn_bin_reader_t *r, const char **out, size_t *out_len, size_t max_len);

/* Framed envelope encoding/decoding with CRC-32 integrity check. */
pn_status_t pn_bin_frame_encode(uint8_t msg_type, uint16_t flags,
                                const uint8_t *payload, size_t payload_len,
                                size_t max_payload_len, pn_buf_t *out, pn_error_t *err);

typedef struct {
  uint8_t version;
  uint8_t msg_type;
  uint16_t flags;
  const uint8_t *payload;
  size_t payload_len;
  size_t total_len;
} pn_bin_frame_t;

/* Returns PN_OK if full valid frame parsed, PN_ERR_WOULDBLOCK if incomplete,
 * or PN_ERR_PROTOCOL / PN_ERR_INTEGRITY / PN_ERR_LIMIT_EXCEEDED on invalid data. */
pn_status_t pn_bin_frame_decode(const uint8_t *data, size_t len, size_t max_payload_len,
                                pn_bin_frame_t *out, pn_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_BINARY_H */
