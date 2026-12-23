#include "pn_json.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pn_json_t *alloc_node(pn_json_type_t type) {
  pn_json_t *n = (pn_json_t *)calloc(1, sizeof(*n));
  if (n) n->type = type;
  return n;
}

pn_json_t *pn_json_null(void) { return alloc_node(PN_JSON_NULL); }

pn_json_t *pn_json_bool(bool b) {
  pn_json_t *n = alloc_node(PN_JSON_BOOL);
  if (n) n->as.b = b;
  return n;
}

pn_json_t *pn_json_int(int64_t i) {
  pn_json_t *n = alloc_node(PN_JSON_INT);
  if (n) n->as.i = i;
  return n;
}

pn_json_t *pn_json_num(double v) {
  pn_json_t *n = alloc_node(PN_JSON_NUM);
  if (n) n->as.n = v;
  return n;
}

pn_json_t *pn_json_string(const char *s, size_t len) {
  pn_json_t *n = alloc_node(PN_JSON_STRING);
  if (!n) return NULL;
  n->as.str.ptr = (char *)malloc(len + 1);
  if (!n->as.str.ptr) {
    free(n);
    return NULL;
  }
  if (len > 0 && s) memcpy(n->as.str.ptr, s, len);
  n->as.str.ptr[len] = '\0';
  n->as.str.len = len;
  return n;
}

pn_json_t *pn_json_cstr(const char *s) {
  if (!s) return pn_json_null();
  return pn_json_string(s, strlen(s));
}

pn_json_t *pn_json_array(void) { return alloc_node(PN_JSON_ARRAY); }
pn_json_t *pn_json_object(void) { return alloc_node(PN_JSON_OBJECT); }

void pn_json_free(pn_json_t *v) {
  if (!v) return;
  switch (v->type) {
    case PN_JSON_STRING:
      free(v->as.str.ptr);
      break;
    case PN_JSON_ARRAY:
      for (size_t i = 0; i < v->as.arr.len; i++) {
        pn_json_free(v->as.arr.items[i]);
      }
      free(v->as.arr.items);
      break;
    case PN_JSON_OBJECT:
      for (size_t i = 0; i < v->as.obj.len; i++) {
        free(v->as.obj.entries[i].key);
        pn_json_free(v->as.obj.entries[i].val);
      }
      free(v->as.obj.entries);
      break;
    default:
      break;
  }
  free(v);
}

pn_status_t pn_json_array_push(pn_json_t *arr, pn_json_t *val) {
  if (!arr || arr->type != PN_JSON_ARRAY || !val) return PN_ERR_INVALID_ARG;
  if (arr->as.arr.len == arr->as.arr.cap) {
    size_t ncap = arr->as.arr.cap == 0 ? 8 : arr->as.arr.cap * 2;
    pn_json_t **items = (pn_json_t **)realloc(arr->as.arr.items, ncap * sizeof(*items));
    if (!items) return PN_ERR_NOMEM;
    arr->as.arr.items = items;
    arr->as.arr.cap = ncap;
  }
  arr->as.arr.items[arr->as.arr.len++] = val;
  return PN_OK;
}

pn_status_t pn_json_object_set(pn_json_t *obj, const char *key, pn_json_t *val) {
  if (!obj || obj->type != PN_JSON_OBJECT || !key || !val) return PN_ERR_INVALID_ARG;
  for (size_t i = 0; i < obj->as.obj.len; i++) {
    if (strcmp(obj->as.obj.entries[i].key, key) == 0) {
      pn_json_free(obj->as.obj.entries[i].val);
      obj->as.obj.entries[i].val = val;
      return PN_OK;
    }
  }
  if (obj->as.obj.len == obj->as.obj.cap) {
    size_t ncap = obj->as.obj.cap == 0 ? 8 : obj->as.obj.cap * 2;
    pn_json_kv_t *entries = (pn_json_kv_t *)realloc(obj->as.obj.entries, ncap * sizeof(*entries));
    if (!entries) return PN_ERR_NOMEM;
    obj->as.obj.entries = entries;
    obj->as.obj.cap = ncap;
  }
  size_t klen = strlen(key);
  char *kdup = (char *)malloc(klen + 1);
  if (!kdup) return PN_ERR_NOMEM;
  memcpy(kdup, key, klen + 1);
  obj->as.obj.entries[obj->as.obj.len].key = kdup;
  obj->as.obj.entries[obj->as.obj.len].val = val;
  obj->as.obj.len++;
  return PN_OK;
}

pn_json_t *pn_json_get(const pn_json_t *obj, const char *key) {
  if (!obj || obj->type != PN_JSON_OBJECT || !key) return NULL;
  for (size_t i = 0; i < obj->as.obj.len; i++) {
    if (strcmp(obj->as.obj.entries[i].key, key) == 0) {
      return obj->as.obj.entries[i].val;
    }
  }
  return NULL;
}

const char *pn_json_get_str(const pn_json_t *obj, const char *key, const char *fallback) {
  pn_json_t *v = pn_json_get(obj, key);
  return (v && v->type == PN_JSON_STRING) ? v->as.str.ptr : fallback;
}

int64_t pn_json_get_int(const pn_json_t *obj, const char *key, int64_t fallback) {
  pn_json_t *v = pn_json_get(obj, key);
  if (!v) return fallback;
  if (v->type == PN_JSON_INT) return v->as.i;
  if (v->type == PN_JSON_NUM && isfinite(v->as.n)) return (int64_t)v->as.n;
  return fallback;
}

double pn_json_get_num(const pn_json_t *obj, const char *key, double fallback) {
  pn_json_t *v = pn_json_get(obj, key);
  if (!v) return fallback;
  if (v->type == PN_JSON_NUM) return v->as.n;
  if (v->type == PN_JSON_INT) return (double)v->as.i;
  return fallback;
}

bool pn_json_get_bool(const pn_json_t *obj, const char *key, bool fallback) {
  pn_json_t *v = pn_json_get(obj, key);
  return (v && v->type == PN_JSON_BOOL) ? v->as.b : fallback;
}

/* --- Parser --- */
typedef struct {
  const char *s;
  size_t len;
  size_t pos;
  uint32_t max_depth;
  pn_error_t *err;
} jparser_t;

static void skip_ws(jparser_t *p) {
  while (p->pos < p->len) {
    char c = p->s[p->pos];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
    else break;
  }
}

static bool parse_hex4(jparser_t *p, uint32_t *out) {
  if (p->pos + 4 > p->len) return false;
  uint32_t val = 0;
  for (int i = 0; i < 4; i++) {
    char c = p->s[p->pos++];
    val <<= 4;
    if (c >= '0' && c <= '9') val |= (uint32_t)(c - '0');
    else if (c >= 'a' && c <= 'f') val |= (uint32_t)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') val |= (uint32_t)(c - 'A' + 10);
    else return false;
  }
  *out = val;
  return true;
}

static pn_status_t append_utf8(pn_buf_t *b, uint32_t cp) {
  uint8_t tmp[4];
  size_t n = 0;
  if (cp <= 0x7Fu) {
    tmp[0] = (uint8_t)cp;
    n = 1;
  } else if (cp <= 0x7FFu) {
    tmp[0] = (uint8_t)(0xC0u | (cp >> 6));
    tmp[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
    n = 2;
  } else if (cp <= 0xFFFFu) {
    tmp[0] = (uint8_t)(0xE0u | (cp >> 12));
    tmp[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
    tmp[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
    n = 3;
  } else if (cp <= 0x10FFFFu) {
    tmp[0] = (uint8_t)(0xF0u | (cp >> 18));
    tmp[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
    tmp[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
    tmp[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
    n = 4;
  } else {
    return PN_ERR_PROTOCOL;
  }
  return pn_buf_append(b, tmp, n);
}

static pn_status_t parse_string_buf(jparser_t *p, pn_buf_t *out) {
  if (p->pos >= p->len || p->s[p->pos] != '"') {
    return pn_err_set(p->err, PN_ERR_PROTOCOL, "expected '\"'");
  }
  p->pos++;
  while (p->pos < p->len) {
    unsigned char c = (unsigned char)p->s[p->pos++];
    if (c == '"') return PN_OK;
    if (c < 0x20u) {
      return pn_err_set(p->err, PN_ERR_PROTOCOL, "unescaped control character in JSON string");
    }
    if (c == '\\') {
      if (p->pos >= p->len) return pn_err_set(p->err, PN_ERR_PROTOCOL, "unterminated escape");
      char e = p->s[p->pos++];
      pn_status_t st = PN_OK;
      switch (e) {
        case '"':  st = pn_buf_append_byte(out, '"'); break;
        case '\\': st = pn_buf_append_byte(out, '\\'); break;
        case '/':  st = pn_buf_append_byte(out, '/'); break;
        case 'b':  st = pn_buf_append_byte(out, '\b'); break;
        case 'f':  st = pn_buf_append_byte(out, '\f'); break;
        case 'n':  st = pn_buf_append_byte(out, '\n'); break;
        case 'r':  st = pn_buf_append_byte(out, '\r'); break;
        case 't':  st = pn_buf_append_byte(out, '\t'); break;
        case 'u': {
          uint32_t cp = 0;
          if (!parse_hex4(p, &cp)) return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid \\u escape");
          if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (p->pos + 2 > p->len || p->s[p->pos] != '\\' || p->s[p->pos + 1] != 'u') {
              return pn_err_set(p->err, PN_ERR_PROTOCOL, "unpaired high surrogate");
            }
            p->pos += 2;
            uint32_t lo = 0;
            if (!parse_hex4(p, &lo) || lo < 0xDC00u || lo > 0xDFFFu) {
              return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid low surrogate");
            }
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
          } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return pn_err_set(p->err, PN_ERR_PROTOCOL, "unexpected low surrogate");
          }
          st = append_utf8(out, cp);
          break;
        }
        default:
          return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid escape '\\%c'", e);
      }
      if (st != PN_OK) return pn_err_set(p->err, st, "string buffer error");
    } else {
      pn_status_t st = pn_buf_append_byte(out, c);
      if (st != PN_OK) return pn_err_set(p->err, st, "string buffer error");
    }
  }
  return pn_err_set(p->err, PN_ERR_PROTOCOL, "unterminated JSON string");
}

static pn_status_t parse_value(jparser_t *p, uint32_t depth, pn_json_t **out);

static pn_status_t parse_number(jparser_t *p, pn_json_t **out) {
  size_t start = p->pos;
  bool is_float = false;
  if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
  if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
    return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid JSON number");
  }
  if (p->s[p->pos] == '0') {
    p->pos++;
  } else {
    while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) p->pos++;
  }
  if (p->pos < p->len && p->s[p->pos] == '.') {
    is_float = true;
    p->pos++;
    if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
      return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid fraction in JSON number");
    }
    while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) p->pos++;
  }
  if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
    is_float = true;
    p->pos++;
    if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
    if (p->pos >= p->len || !isdigit((unsigned char)p->s[p->pos])) {
      return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid exponent in JSON number");
    }
    while (p->pos < p->len && isdigit((unsigned char)p->s[p->pos])) p->pos++;
  }
  size_t nlen = p->pos - start;
  if (nlen > 128) return pn_err_set(p->err, PN_ERR_LIMIT_EXCEEDED, "JSON number too long");
  char numbuf[129];
  memcpy(numbuf, p->s + start, nlen);
  numbuf[nlen] = '\0';

  if (!is_float) {
    errno = 0;
    char *endp = NULL;
    long long iv = strtoll(numbuf, &endp, 10);
    if (errno == 0 && endp == numbuf + nlen) {
      *out = pn_json_int((int64_t)iv);
      return *out ? PN_OK : PN_ERR_NOMEM;
    }
  }
  errno = 0;
  char *endp = NULL;
  double dv = strtod(numbuf, &endp);
  if (errno == ERANGE || endp != numbuf + nlen || !isfinite(dv)) {
    return pn_err_set(p->err, PN_ERR_PROTOCOL, "JSON number out of range");
  }
  *out = pn_json_num(dv);
  return *out ? PN_OK : PN_ERR_NOMEM;
}

static pn_status_t parse_value(jparser_t *p, uint32_t depth, pn_json_t **out) {
  if (depth > p->max_depth) {
    return pn_err_set(p->err, PN_ERR_LIMIT_EXCEEDED, "JSON nesting depth exceeded (%u)", p->max_depth);
  }
  skip_ws(p);
  if (p->pos >= p->len) return pn_err_set(p->err, PN_ERR_PROTOCOL, "unexpected end of JSON");

  char c = p->s[p->pos];
  if (c == 'n') {
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "null", 4) == 0) {
      p->pos += 4;
      *out = pn_json_null();
      return *out ? PN_OK : PN_ERR_NOMEM;
    }
    return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid literal");
  }
  if (c == 't') {
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "true", 4) == 0) {
      p->pos += 4;
      *out = pn_json_bool(true);
      return *out ? PN_OK : PN_ERR_NOMEM;
    }
    return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid literal");
  }
  if (c == 'f') {
    if (p->pos + 5 <= p->len && memcmp(p->s + p->pos, "false", 5) == 0) {
      p->pos += 5;
      *out = pn_json_bool(false);
      return *out ? PN_OK : PN_ERR_NOMEM;
    }
    return pn_err_set(p->err, PN_ERR_PROTOCOL, "invalid literal");
  }
  if (c == '"') {
    pn_buf_t sb;
    pn_buf_init(&sb, PN_MAX_JSON_BYTES);
    pn_status_t st = parse_string_buf(p, &sb);
    if (st != PN_OK) {
      pn_buf_free(&sb);
      return st;
    }
    *out = pn_json_string(sb.data ? (const char *)sb.data : "", sb.len);
    pn_buf_free(&sb);
    return *out ? PN_OK : PN_ERR_NOMEM;
  }
  if (c == '-' || isdigit((unsigned char)c)) {
    return parse_number(p, out);
  }
  if (c == '[') {
    p->pos++;
    pn_json_t *arr = pn_json_array();
    if (!arr) return PN_ERR_NOMEM;
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') {
      p->pos++;
      *out = arr;
      return PN_OK;
    }
    for (;;) {
      pn_json_t *item = NULL;
      pn_status_t st = parse_value(p, depth + 1, &item);
      if (st != PN_OK) { pn_json_free(arr); return st; }
      st = pn_json_array_push(arr, item);
      if (st != PN_OK) { pn_json_free(item); pn_json_free(arr); return st; }
      skip_ws(p);
      if (p->pos >= p->len) {
        pn_json_free(arr);
        return pn_err_set(p->err, PN_ERR_PROTOCOL, "unterminated JSON array");
      }
      if (p->s[p->pos] == ']') { p->pos++; *out = arr; return PN_OK; }
      if (p->s[p->pos] != ',') {
        pn_json_free(arr);
        return pn_err_set(p->err, PN_ERR_PROTOCOL, "expected ',' or ']'");
      }
      p->pos++;
    }
  }
  if (c == '{') {
    p->pos++;
    pn_json_t *obj = pn_json_object();
    if (!obj) return PN_ERR_NOMEM;
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') {
      p->pos++;
      *out = obj;
      return PN_OK;
    }
    for (;;) {
      skip_ws(p);
      pn_buf_t kb;
      pn_buf_init(&kb, 65536);
      pn_status_t st = parse_string_buf(p, &kb);
      if (st != PN_OK) { pn_buf_free(&kb); pn_json_free(obj); return st; }
      skip_ws(p);
      if (p->pos >= p->len || p->s[p->pos] != ':') {
        pn_buf_free(&kb);
        pn_json_free(obj);
        return pn_err_set(p->err, PN_ERR_PROTOCOL, "expected ':' after object key");
      }
      p->pos++;
      pn_json_t *val = NULL;
      st = parse_value(p, depth + 1, &val);
      if (st != PN_OK) { pn_buf_free(&kb); pn_json_free(obj); return st; }
      st = pn_json_object_set(obj, kb.data ? (const char *)kb.data : "", val);
      pn_buf_free(&kb);
      if (st != PN_OK) { pn_json_free(val); pn_json_free(obj); return st; }
      skip_ws(p);
      if (p->pos >= p->len) {
        pn_json_free(obj);
        return pn_err_set(p->err, PN_ERR_PROTOCOL, "unterminated JSON object");
      }
      if (p->s[p->pos] == '}') { p->pos++; *out = obj; return PN_OK; }
      if (p->s[p->pos] != ',') {
        pn_json_free(obj);
        return pn_err_set(p->err, PN_ERR_PROTOCOL, "expected ',' or '}'");
      }
      p->pos++;
    }
  }
  return pn_err_set(p->err, PN_ERR_PROTOCOL, "unexpected character '%c' in JSON", c);
}

pn_status_t pn_json_parse(const char *text, size_t len, uint32_t max_depth,
                          pn_json_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!text || !out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null JSON input");
  if (len > PN_MAX_JSON_BYTES) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "JSON input exceeds limit");
  }
  if (!pn_utf8_valid((const uint8_t *)text, len)) {
    return pn_err_set(err, PN_ERR_PROTOCOL, "invalid UTF-8 in JSON input");
  }
  jparser_t p = { text, len, 0, max_depth > 0 ? max_depth : PN_MAX_JSON_DEPTH, err };
  pn_json_t *root = NULL;
  pn_status_t st = parse_value(&p, 0, &root);
  if (st != PN_OK) return st;
  skip_ws(&p);
  if (p.pos != p.len) {
    pn_json_free(root);
    return pn_err_set(err, PN_ERR_PROTOCOL, "trailing characters after JSON value");
  }
  *out = root;
  return PN_OK;
}

pn_status_t pn_json_append_escaped_str(pn_buf_t *out, const char *s, size_t len) {
  pn_status_t st = pn_buf_append_byte(out, '"');
  if (st != PN_OK) return st;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)s[i];
    switch (c) {
      case '"':  st = pn_buf_append_str(out, "\\\""); break;
      case '\\': st = pn_buf_append_str(out, "\\\\"); break;
      case '\b': st = pn_buf_append_str(out, "\\b"); break;
      case '\f': st = pn_buf_append_str(out, "\\f"); break;
      case '\n': st = pn_buf_append_str(out, "\\n"); break;
      case '\r': st = pn_buf_append_str(out, "\\r"); break;
      case '\t': st = pn_buf_append_str(out, "\\t"); break;
      default:
        if (c < 0x20u) {
          st = pn_buf_appendf(out, "\\u%04x", (unsigned)c);
        } else {
          st = pn_buf_append_byte(out, c);
        }
        break;
    }
    if (st != PN_OK) return st;
  }
  return pn_buf_append_byte(out, '"');
}

static pn_status_t write_indent(pn_buf_t *out, uint32_t depth) {
  for (uint32_t i = 0; i < depth; i++) {
    pn_status_t st = pn_buf_append_str(out, "  ");
    if (st != PN_OK) return st;
  }
  return PN_OK;
}

static pn_status_t stringify_node(const pn_json_t *v, pn_buf_t *out, bool pretty,
                                  uint32_t depth, pn_error_t *err) {
  if (depth > PN_MAX_JSON_DEPTH) {
    return pn_err_set(err, PN_ERR_LIMIT_EXCEEDED, "JSON stringify depth exceeded");
  }
  if (!v) return pn_buf_append_str(out, "null");
  switch (v->type) {
    case PN_JSON_NULL:
      return pn_buf_append_str(out, "null");
    case PN_JSON_BOOL:
      return pn_buf_append_str(out, v->as.b ? "true" : "false");
    case PN_JSON_INT:
      return pn_buf_appendf(out, "%lld", (long long)v->as.i);
    case PN_JSON_NUM:
      if (!isfinite(v->as.n)) return pn_buf_append_str(out, "null");
      return pn_buf_appendf(out, "%.15g", v->as.n);
    case PN_JSON_STRING:
      return pn_json_append_escaped_str(out, v->as.str.ptr, v->as.str.len);
    case PN_JSON_ARRAY: {
      pn_status_t st = pn_buf_append_byte(out, '[');
      if (st != PN_OK) return st;
      for (size_t i = 0; i < v->as.arr.len; i++) {
        if (i > 0) {
          st = pn_buf_append_byte(out, ',');
          if (st != PN_OK) return st;
        }
        if (pretty) {
          st = pn_buf_append_byte(out, '\n');
          if (st != PN_OK) return st;
          st = write_indent(out, depth + 1);
          if (st != PN_OK) return st;
        }
        st = stringify_node(v->as.arr.items[i], out, pretty, depth + 1, err);
        if (st != PN_OK) return st;
      }
      if (pretty && v->as.arr.len > 0) {
        st = pn_buf_append_byte(out, '\n');
        if (st != PN_OK) return st;
        st = write_indent(out, depth);
        if (st != PN_OK) return st;
      }
      return pn_buf_append_byte(out, ']');
    }
    case PN_JSON_OBJECT: {
      pn_status_t st = pn_buf_append_byte(out, '{');
      if (st != PN_OK) return st;
      for (size_t i = 0; i < v->as.obj.len; i++) {
        if (i > 0) {
          st = pn_buf_append_byte(out, ',');
          if (st != PN_OK) return st;
        }
        if (pretty) {
          st = pn_buf_append_byte(out, '\n');
          if (st != PN_OK) return st;
          st = write_indent(out, depth + 1);
          if (st != PN_OK) return st;
        }
        const char *k = v->as.obj.entries[i].key;
        st = pn_json_append_escaped_str(out, k, strlen(k));
        if (st != PN_OK) return st;
        st = pn_buf_append_str(out, pretty ? ": " : ":");
        if (st != PN_OK) return st;
        st = stringify_node(v->as.obj.entries[i].val, out, pretty, depth + 1, err);
        if (st != PN_OK) return st;
      }
      if (pretty && v->as.obj.len > 0) {
        st = pn_buf_append_byte(out, '\n');
        if (st != PN_OK) return st;
        st = write_indent(out, depth);
        if (st != PN_OK) return st;
      }
      return pn_buf_append_byte(out, '}');
    }
  }
  return pn_err_set(err, PN_ERR_INVALID_ARG, "unknown JSON type");
}

pn_status_t pn_json_stringify(const pn_json_t *v, pn_buf_t *out, bool pretty, pn_error_t *err) {
  pn_err_clear(err);
  if (!out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null output buffer");
  pn_status_t st = stringify_node(v, out, pretty, 0, err);
  if (st != PN_OK && err && err->code == PN_OK) {
    return pn_err_set(err, st, "JSON stringify failed");
  }
  return st;
}
