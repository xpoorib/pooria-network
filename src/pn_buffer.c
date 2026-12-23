#include "pn_buffer.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void pn_buf_init(pn_buf_t *b, size_t max_cap) {
  if (!b) return;
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
  b->max_cap = max_cap > 0 ? max_cap : PN_MAX_HTTP_BODY_BYTES;
}

void pn_buf_free(pn_buf_t *b) {
  if (!b) return;
  free(b->data);
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

void pn_buf_clear(pn_buf_t *b) {
  if (!b) return;
  b->len = 0;
  if (b->data && b->cap > 0) b->data[0] = '\0';
}

pn_status_t pn_buf_reserve(pn_buf_t *b, size_t additional) {
  if (!b) return PN_ERR_INVALID_ARG;
  if (additional > SIZE_MAX - b->len - 1) return PN_ERR_OVERFLOW;
  size_t need = b->len + additional + 1;
  if (need <= b->cap) return PN_OK;
  if (b->max_cap > 0 && b->len + additional > b->max_cap) {
    return PN_ERR_LIMIT_EXCEEDED;
  }
  size_t new_cap = b->cap == 0 ? 256 : b->cap;
  while (new_cap < need) {
    if (new_cap > SIZE_MAX / 2) {
      new_cap = need;
      break;
    }
    new_cap *= 2;
  }
  if (b->max_cap > 0 && new_cap > b->max_cap + 1) {
    new_cap = b->max_cap + 1;
  }
  uint8_t *p = (uint8_t *)realloc(b->data, new_cap);
  if (!p) return PN_ERR_NOMEM;
  b->data = p;
  b->cap = new_cap;
  return PN_OK;
}

pn_status_t pn_buf_append(pn_buf_t *b, const void *src, size_t n) {
  if (!b) return PN_ERR_INVALID_ARG;
  if (n == 0) return PN_OK;
  if (!src) return PN_ERR_INVALID_ARG;
  pn_status_t st = pn_buf_reserve(b, n);
  if (st != PN_OK) return st;
  memcpy(b->data + b->len, src, n);
  b->len += n;
  b->data[b->len] = '\0';
  return PN_OK;
}

pn_status_t pn_buf_append_byte(pn_buf_t *b, uint8_t byte) {
  return pn_buf_append(b, &byte, 1);
}

pn_status_t pn_buf_append_str(pn_buf_t *b, const char *s) {
  if (!s) return PN_OK;
  return pn_buf_append(b, s, strlen(s));
}

pn_status_t pn_buf_appendf(pn_buf_t *b, const char *fmt, ...) {
  if (!b || !fmt) return PN_ERR_INVALID_ARG;
  va_list ap, ap2;
  va_start(ap, fmt);
  va_copy(ap2, ap);
  int need = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (need < 0) {
    va_end(ap2);
    return PN_ERR_INVALID_ARG;
  }
  pn_status_t st = pn_buf_reserve(b, (size_t)need);
  if (st != PN_OK) {
    va_end(ap2);
    return st;
  }
  vsnprintf((char *)b->data + b->len, (size_t)need + 1, fmt, ap2);
  va_end(ap2);
  b->len += (size_t)need;
  return PN_OK;
}

void pn_buf_consume(pn_buf_t *b, size_t n) {
  if (!b || n == 0) return;
  if (n >= b->len) {
    b->len = 0;
    if (b->data && b->cap > 0) b->data[0] = '\0';
    return;
  }
  memmove(b->data, b->data + n, b->len - n);
  b->len -= n;
  b->data[b->len] = '\0';
}

pn_status_t pn_buf_cstr(pn_buf_t *b) {
  if (!b) return PN_ERR_INVALID_ARG;
  pn_status_t st = pn_buf_reserve(b, 0);
  if (st != PN_OK) return st;
  b->data[b->len] = '\0';
  return PN_OK;
}

/* Ring buffer */
pn_status_t pn_ring_init(pn_ring_t *r, size_t cap) {
  if (!r || cap == 0) return PN_ERR_INVALID_ARG;
  r->data = (uint8_t *)malloc(cap);
  if (!r->data) return PN_ERR_NOMEM;
  r->cap = cap;
  r->head = 0;
  r->tail = 0;
  r->len = 0;
  return PN_OK;
}

void pn_ring_free(pn_ring_t *r) {
  if (!r) return;
  free(r->data);
  memset(r, 0, sizeof(*r));
}

void pn_ring_clear(pn_ring_t *r) {
  if (!r) return;
  r->head = 0;
  r->tail = 0;
  r->len = 0;
}

size_t pn_ring_avail(const pn_ring_t *r) {
  return r ? r->len : 0;
}

size_t pn_ring_space(const pn_ring_t *r) {
  return r ? (r->cap - r->len) : 0;
}

size_t pn_ring_write(pn_ring_t *r, const uint8_t *src, size_t n) {
  if (!r || !src || n == 0) return 0;
  size_t space = r->cap - r->len;
  if (n > space) n = space;
  size_t first = r->cap - r->head;
  if (first > n) first = n;
  memcpy(r->data + r->head, src, first);
  if (n > first) {
    memcpy(r->data, src + first, n - first);
  }
  r->head = (r->head + n) % r->cap;
  r->len += n;
  return n;
}

size_t pn_ring_peek(const pn_ring_t *r, uint8_t *dst, size_t n) {
  if (!r || !dst || n == 0) return 0;
  if (n > r->len) n = r->len;
  size_t first = r->cap - r->tail;
  if (first > n) first = n;
  memcpy(dst, r->data + r->tail, first);
  if (n > first) {
    memcpy(dst + first, r->data, n - first);
  }
  return n;
}

size_t pn_ring_read(pn_ring_t *r, uint8_t *dst, size_t n) {
  size_t got = pn_ring_peek(r, dst, n);
  if (got > 0) {
    r->tail = (r->tail + got) % r->cap;
    r->len -= got;
  }
  return got;
}

/* IEEE 802.3 CRC-32 (non-cryptographic framing checksum) */
uint32_t pn_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
  static uint32_t table[256];
  static bool ready = false;
  if (!ready) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int j = 0; j < 8; j++) {
        c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      }
      table[i] = c;
    }
    ready = true;
  }
  uint32_t c = ~crc;
  for (size_t i = 0; i < len; i++) {
    c = table[(c ^ data[i]) & 0xFFu] ^ (c >> 8);
  }
  return ~c;
}

uint32_t pn_crc32(const uint8_t *data, size_t len) {
  return pn_crc32_update(0u, data, len);
}

/* Strict UTF-8 validation (RFC 3629) */
bool pn_utf8_valid(const uint8_t *data, size_t len) {
  if (!data && len > 0) return false;
  size_t i = 0;
  while (i < len) {
    uint8_t b0 = data[i];
    if (b0 <= 0x7Fu) {
      i++;
    } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
      if (i + 1 >= len) return false;
      uint8_t b1 = data[i + 1];
      if ((b1 & 0xC0u) != 0x80u) return false;
      i += 2;
    } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
      if (i + 2 >= len) return false;
      uint8_t b1 = data[i + 1];
      uint8_t b2 = data[i + 2];
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
      if (b0 == 0xE0u && b1 < 0xA0u) return false; /* overlong */
      if (b0 == 0xEDu && b1 >= 0xA0u) return false; /* UTF-16 surrogates */
      i += 3;
    } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
      if (i + 3 >= len) return false;
      uint8_t b1 = data[i + 1];
      uint8_t b2 = data[i + 2];
      uint8_t b3 = data[i + 3];
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
      if (b0 == 0xF0u && b1 < 0x90u) return false; /* overlong */
      if (b0 == 0xF4u && b1 > 0x8Fu) return false; /* > U+10FFFF */
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

void pn_hex_encode(const uint8_t *src, size_t len, char *dst) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    dst[i * 2] = hex[(src[i] >> 4) & 0x0Fu];
    dst[i * 2 + 1] = hex[src[i] & 0x0Fu];
  }
  dst[len * 2] = '\0';
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

pn_status_t pn_hex_decode(const char *hex, size_t hex_len, uint8_t *dst, size_t *out_len, size_t max_out) {
  if (!hex || !dst || (hex_len & 1u) != 0) return PN_ERR_INVALID_ARG;
  size_t n = hex_len / 2;
  if (n > max_out) return PN_ERR_LIMIT_EXCEEDED;
  for (size_t i = 0; i < n; i++) {
    int hi = hex_val(hex[i * 2]);
    int lo = hex_val(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return PN_ERR_INVALID_ARG;
    dst[i] = (uint8_t)((hi << 4) | lo);
  }
  if (out_len) *out_len = n;
  return PN_OK;
}

/* RFC 4648 Base64 */
pn_status_t pn_base64_encode(const uint8_t *src, size_t len, char *dst, size_t dst_cap, size_t *out_len) {
  static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if ((!src && len > 0) || !dst) return PN_ERR_INVALID_ARG;
  if (len > (SIZE_MAX - 2) / 4 * 3) return PN_ERR_OVERFLOW;
  size_t need = ((len + 2) / 3) * 4;
  if (dst_cap < need + 1) return PN_ERR_LIMIT_EXCEEDED;
  size_t j = 0;
  for (size_t i = 0; i < len; i += 3) {
    uint32_t a = src[i];
    uint32_t b = (i + 1 < len) ? src[i + 1] : 0;
    uint32_t c = (i + 2 < len) ? src[i + 2] : 0;
    uint32_t tri = (a << 16) | (b << 8) | c;
    dst[j++] = tbl[(tri >> 18) & 0x3Fu];
    dst[j++] = tbl[(tri >> 12) & 0x3Fu];
    dst[j++] = (i + 1 < len) ? tbl[(tri >> 6) & 0x3Fu] : '=';
    dst[j++] = (i + 2 < len) ? tbl[tri & 0x3Fu] : '=';
  }
  dst[j] = '\0';
  if (out_len) *out_len = j;
  return PN_OK;
}

static int b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

pn_status_t pn_base64_decode(const char *src, size_t len, uint8_t *dst, size_t dst_cap, size_t *out_len) {
  if (!src || !dst || (len % 4) != 0) return PN_ERR_INVALID_ARG;
  if (len == 0) {
    if (out_len) *out_len = 0;
    return PN_OK;
  }
  size_t pad = 0;
  if (src[len - 1] == '=') pad++;
  if (src[len - 2] == '=') pad++;
  size_t out_n = (len / 4) * 3 - pad;
  if (out_n > dst_cap) return PN_ERR_LIMIT_EXCEEDED;
  size_t j = 0;
  for (size_t i = 0; i < len; i += 4) {
    bool is_last = (i + 4 == len);
    int a = b64_val((unsigned char)src[i]);
    int b = b64_val((unsigned char)src[i + 1]);
    int c = (is_last && src[i + 2] == '=') ? -2 : b64_val((unsigned char)src[i + 2]);
    int d = (is_last && src[i + 3] == '=') ? -2 : b64_val((unsigned char)src[i + 3]);
    if (a < 0 || b < 0 || c == -1 || d == -1) return PN_ERR_INVALID_ARG;
    if (c == -2 && d != -2) return PN_ERR_INVALID_ARG;
    if (c == -2 && (b & 0x0F) != 0) return PN_ERR_INVALID_ARG; /* non-canonical */
    if (d == -2 && c >= 0 && (c & 0x03) != 0) return PN_ERR_INVALID_ARG;
    uint32_t tri = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                   ((uint32_t)(c >= 0 ? c : 0) << 6) | (uint32_t)(d >= 0 ? d : 0);
    dst[j++] = (uint8_t)((tri >> 16) & 0xFFu);
    if (c >= 0) dst[j++] = (uint8_t)((tri >> 8) & 0xFFu);
    if (d >= 0) dst[j++] = (uint8_t)(tri & 0xFFu);
  }
  if (out_len) *out_len = j;
  return PN_OK;
}
