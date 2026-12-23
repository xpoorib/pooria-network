#ifndef POORIA_NET_FILETRANSFER_H
#define POORIA_NET_FILETRANSFER_H

#include "pn_types.h"
#include "pn_socket.h"
#include "pn_tls.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Safe chunked file transfer protocol over TCP/TLS (PNET binary frames).
 * Protections:
 *  - Strict relative-filename validation (rejects '..', '/', '\\', NUL, control chars).
 *  - Atomic write (writes to <dest>.part.<pid>.<rand>, verifies SHA-256, then rename()).
 *  - Resume support via starting byte offset.
 *  - Hard max_file_bytes enforcement.
 */

#define PN_FT_CHUNK_SIZE   (64U * 1024U)

typedef void (*pn_ft_progress_cb)(uint64_t transferred, uint64_t total, void *userdata);

typedef struct {
  uint64_t file_size;
  uint64_t transferred;
  uint64_t offset;
  char sha256_hex[65];
  bool integrity_ok;
  uint64_t elapsed_ms;
} pn_ft_result_t;

/* Reject path traversal, absolute paths, separators, NULs, empty names. */
pn_status_t pn_ft_validate_name(const char *name, pn_error_t *err);
/* Join base_dir + validated name safely. */
pn_status_t pn_ft_safe_join(const char *base_dir, const char *name,
                            char *out_path, size_t out_sz, pn_error_t *err);

/* Upload local_path as remote_name to a connected fd (optional resume offset). */
pn_status_t pn_ft_send_file(int fd, pn_tls_conn_t *tls,
                            const char *local_path, const char *remote_name,
                            uint64_t max_bytes, uint64_t resume_offset,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            pn_ft_progress_cb on_progress, void *userdata,
                            pn_ft_result_t *out, pn_error_t *err);

/* Receive one file into dest_dir atomically, verifying SHA-256 digest. */
pn_status_t pn_ft_recv_file(int fd, pn_tls_conn_t *tls,
                            const char *dest_dir, uint64_t max_bytes,
                            int32_t timeout_ms, const pn_cancel_t *cancel,
                            pn_ft_progress_cb on_progress, void *userdata,
                            char *out_saved_path, size_t path_sz,
                            pn_ft_result_t *out, pn_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_FILETRANSFER_H */
