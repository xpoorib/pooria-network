#ifndef POORIA_NET_TYPES_H
#define POORIA_NET_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POORIA_NET_VERSION_MAJOR 0
#define POORIA_NET_VERSION_MINOR 1
#define POORIA_NET_VERSION_PATCH 0
#define POORIA_NET_VERSION_STR   "0.1.0"

/* Default security and resource limits (override per-request/server via config). */
#define PN_MAX_ERR_LEN            256
#define PN_DEFAULT_TIMEOUT_MS     15000
#define PN_MAX_URL_LEN            4096
#define PN_MAX_HOST_LEN           255
#define PN_MAX_HTTP_HEADER_BYTES  (64U * 1024U)
#define PN_MAX_HTTP_HEADERS       128
#define PN_MAX_HTTP_BODY_BYTES    (16U * 1024U * 1024U)
#define PN_MAX_HTTP_REDIRECTS     8
#define PN_MAX_WS_FRAME_BYTES     (4U * 1024U * 1024U)
#define PN_MAX_WS_MSG_BYTES       (16U * 1024U * 1024U)
#define PN_MAX_JSON_DEPTH         64
#define PN_MAX_JSON_BYTES         (16U * 1024U * 1024U)
#define PN_MAX_RPC_MSG_BYTES      (4U * 1024U * 1024U)
#define PN_MAX_FILE_BYTES         (512ULL * 1024ULL * 1024ULL)
#define PN_MAX_UDP_PAYLOAD        1472U
#define PN_DEFAULT_MAX_CONNS      1024U
#define PN_DEFAULT_MAX_PER_IP     64U

typedef enum {
  PN_OK = 0,
  PN_ERR_INVALID_ARG      = -1,
  PN_ERR_NOMEM            = -2,
  PN_ERR_IO               = -3,
  PN_ERR_TIMEOUT          = -4,
  PN_ERR_CANCELLED        = -5,
  PN_ERR_CLOSED           = -6,
  PN_ERR_WOULDBLOCK       = -7,
  PN_ERR_DNS              = -8,
  PN_ERR_CONNECT          = -9,
  PN_ERR_TLS              = -10,
  PN_ERR_TLS_VERIFY       = -11,
  PN_ERR_TLS_UNAVAILABLE  = -12,
  PN_ERR_PROTOCOL         = -13,
  PN_ERR_LIMIT_EXCEEDED   = -14,
  PN_ERR_RATE_LIMITED     = -15,
  PN_ERR_NOT_FOUND        = -16,
  PN_ERR_EXISTS           = -17,
  PN_ERR_INTEGRITY        = -18,
  PN_ERR_UNSUPPORTED      = -19,
  PN_ERR_FULL             = -20,
  PN_ERR_EMPTY            = -21,
  PN_ERR_BAD_STATE        = -22,
  PN_ERR_OVERFLOW         = -23,
  PN_ERR_RPC              = -24,
  PN_ERR_PATH             = -25
} pn_status_t;

typedef struct {
  pn_status_t code;
  char message[PN_MAX_ERR_LEN];
} pn_error_t;

void pn_err_clear(pn_error_t *err);
pn_status_t pn_err_set(pn_error_t *err, pn_status_t code, const char *fmt, ...);
const char *pn_status_str(pn_status_t code);

/* Cross-platform safe string copy (always NUL-terminates when dstsz > 0). */
size_t pn_strlcpy(char *dst, const char *src, size_t dstsz);
int pn_strcasecmp(const char *a, const char *b);
int pn_strncasecmp(const char *a, const char *b, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_TYPES_H */
