#ifndef POORIA_NET_JSON_H
#define POORIA_NET_JSON_H

#include "pn_types.h"
#include "pn_buffer.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  PN_JSON_NULL = 0,
  PN_JSON_BOOL,
  PN_JSON_INT,
  PN_JSON_NUM,
  PN_JSON_STRING,
  PN_JSON_ARRAY,
  PN_JSON_OBJECT
} pn_json_type_t;

typedef struct pn_json pn_json_t;

typedef struct {
  char *key;
  pn_json_t *val;
} pn_json_kv_t;

struct pn_json {
  pn_json_type_t type;
  union {
    bool b;
    int64_t i;
    double n;
    struct {
      char *ptr;
      size_t len;
    } str;
    struct {
      pn_json_t **items;
      size_t len;
      size_t cap;
    } arr;
    struct {
      pn_json_kv_t *entries;
      size_t len;
      size_t cap;
    } obj;
  } as;
};

/* Constructors */
pn_json_t *pn_json_null(void);
pn_json_t *pn_json_bool(bool b);
pn_json_t *pn_json_int(int64_t i);
pn_json_t *pn_json_num(double n);
pn_json_t *pn_json_string(const char *s, size_t len);
pn_json_t *pn_json_cstr(const char *s);
pn_json_t *pn_json_array(void);
pn_json_t *pn_json_object(void);
void pn_json_free(pn_json_t *v);

/* Mutators (transfer ownership of `val` on PN_OK) */
pn_status_t pn_json_array_push(pn_json_t *arr, pn_json_t *val);
pn_status_t pn_json_object_set(pn_json_t *obj, const char *key, pn_json_t *val);

/* Accessors */
pn_json_t *pn_json_get(const pn_json_t *obj, const char *key);
const char *pn_json_get_str(const pn_json_t *obj, const char *key, const char *fallback);
int64_t pn_json_get_int(const pn_json_t *obj, const char *key, int64_t fallback);
double pn_json_get_num(const pn_json_t *obj, const char *key, double fallback);
bool pn_json_get_bool(const pn_json_t *obj, const char *key, bool fallback);

/* Strict, depth-limited UTF-8 JSON parser and serializer. */
pn_status_t pn_json_parse(const char *text, size_t len, uint32_t max_depth,
                          pn_json_t **out, pn_error_t *err);
pn_status_t pn_json_stringify(const pn_json_t *v, pn_buf_t *out, bool pretty, pn_error_t *err);

/* Safe string escaping helper for fast builders. */
pn_status_t pn_json_append_escaped_str(pn_buf_t *out, const char *s, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_JSON_H */
