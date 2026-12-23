#ifndef POORIA_NET_LOOP_H
#define POORIA_NET_LOOP_H

#include "pn_types.h"
#include "pn_time.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Cross-platform poll()-based asynchronous event loop with:
 *  - I/O readiness watchers (read/write/error)
 *  - Monotonic timers (one-shot & repeating)
 *  - Thread-safe posted tasks via wake pipe
 *  - Cooperative stop & cancellation
 */

typedef struct pn_loop pn_loop_t;
typedef uint64_t pn_timer_id_t;

#define PN_EV_READ  0x01
#define PN_EV_WRITE 0x02
#define PN_EV_ERR   0x04

typedef void (*pn_io_cb)(pn_loop_t *loop, int fd, int revents, void *userdata);
typedef void (*pn_timer_cb)(pn_loop_t *loop, pn_timer_id_t id, void *userdata);
typedef void (*pn_task_cb)(pn_loop_t *loop, void *userdata);

pn_status_t pn_loop_create(pn_loop_t **out, pn_error_t *err);
void pn_loop_destroy(pn_loop_t *loop);

pn_status_t pn_loop_watch(pn_loop_t *loop, int fd, int events, pn_io_cb cb, void *userdata, pn_error_t *err);
pn_status_t pn_loop_modify(pn_loop_t *loop, int fd, int events, pn_error_t *err);
void pn_loop_unwatch(pn_loop_t *loop, int fd);

pn_timer_id_t pn_loop_add_timer(pn_loop_t *loop, uint32_t delay_ms, uint32_t interval_ms,
                                pn_timer_cb cb, void *userdata);
void pn_loop_cancel_timer(pn_loop_t *loop, pn_timer_id_t id);

/* Thread-safe: schedule callback on loop thread and wake poll(). */
pn_status_t pn_loop_post(pn_loop_t *loop, pn_task_cb cb, void *userdata);

/* Run one iteration (waiting up to max_wait_ms, or next timer). Returns events dispatched or <0 error. */
int pn_loop_tick(pn_loop_t *loop, int32_t max_wait_ms);
/* Run until pn_loop_stop() is called or cancel triggers. */
pn_status_t pn_loop_run(pn_loop_t *loop, const pn_cancel_t *cancel);
void pn_loop_stop(pn_loop_t *loop);

size_t pn_loop_watcher_count(const pn_loop_t *loop);
size_t pn_loop_timer_count(const pn_loop_t *loop);

#ifdef __cplusplus
}
#endif

#endif /* POORIA_NET_LOOP_H */
