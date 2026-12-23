#include "pn_loop.h"
#include "pn_socket.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  int fd;
  int events;
  pn_io_cb cb;
  void *userdata;
  bool active;
} watcher_t;

typedef struct {
  pn_timer_id_t id;
  uint64_t fire_ms;
  uint32_t interval_ms;
  pn_timer_cb cb;
  void *userdata;
  bool active;
} timer_entry_t;

typedef struct task_node {
  pn_task_cb cb;
  void *userdata;
  struct task_node *next;
} task_node_t;

struct pn_loop {
  watcher_t *watchers;
  size_t watcher_len;
  size_t watcher_cap;

  timer_entry_t *timers;
  size_t timer_len;
  size_t timer_cap;
  pn_timer_id_t next_timer_id;

  pthread_mutex_t task_mu;
  task_node_t *task_head;
  task_node_t *task_tail;

  int wake_fds[2];
  atomic_bool running;
  atomic_bool stop_flag;
};

pn_status_t pn_loop_create(pn_loop_t **out, pn_error_t *err) {
  pn_err_clear(err);
  if (!out) return pn_err_set(err, PN_ERR_INVALID_ARG, "null loop output");
  pn_loop_t *l = (pn_loop_t *)calloc(1, sizeof(*l));
  if (!l) return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
  l->wake_fds[0] = -1;
  l->wake_fds[1] = -1;
  pn_status_t st = pn_wake_pair(l->wake_fds, err);
  if (st != PN_OK) {
    free(l);
    return st;
  }
  pthread_mutex_init(&l->task_mu, NULL);
  l->next_timer_id = 1;
  atomic_init(&l->running, false);
  atomic_init(&l->stop_flag, false);
  *out = l;
  return PN_OK;
}

void pn_loop_destroy(pn_loop_t *loop) {
  if (!loop) return;
  pthread_mutex_lock(&loop->task_mu);
  task_node_t *n = loop->task_head;
  while (n) {
    task_node_t *next = n->next;
    free(n);
    n = next;
  }
  loop->task_head = loop->task_tail = NULL;
  pthread_mutex_unlock(&loop->task_mu);
  pthread_mutex_destroy(&loop->task_mu);

  if (loop->wake_fds[0] >= 0) close(loop->wake_fds[0]);
  if (loop->wake_fds[1] >= 0) close(loop->wake_fds[1]);
  free(loop->watchers);
  free(loop->timers);
  free(loop);
}

pn_status_t pn_loop_watch(pn_loop_t *loop, int fd, int events, pn_io_cb cb, void *userdata, pn_error_t *err) {
  pn_err_clear(err);
  if (!loop || fd < 0 || !cb) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid watch args");
  for (size_t i = 0; i < loop->watcher_len; i++) {
    if (loop->watchers[i].active && loop->watchers[i].fd == fd) {
      loop->watchers[i].events = events;
      loop->watchers[i].cb = cb;
      loop->watchers[i].userdata = userdata;
      return PN_OK;
    }
  }
  for (size_t i = 0; i < loop->watcher_len; i++) {
    if (!loop->watchers[i].active) {
      loop->watchers[i] = (watcher_t){ fd, events, cb, userdata, true };
      return PN_OK;
    }
  }
  if (loop->watcher_len == loop->watcher_cap) {
    size_t ncap = loop->watcher_cap == 0 ? 16 : loop->watcher_cap * 2;
    watcher_t *nw = (watcher_t *)realloc(loop->watchers, ncap * sizeof(*nw));
    if (!nw) return pn_err_set(err, PN_ERR_NOMEM, "out of memory");
    loop->watchers = nw;
    loop->watcher_cap = ncap;
  }
  loop->watchers[loop->watcher_len++] = (watcher_t){ fd, events, cb, userdata, true };
  return PN_OK;
}

pn_status_t pn_loop_modify(pn_loop_t *loop, int fd, int events, pn_error_t *err) {
  if (!loop || fd < 0) return pn_err_set(err, PN_ERR_INVALID_ARG, "invalid modify args");
  for (size_t i = 0; i < loop->watcher_len; i++) {
    if (loop->watchers[i].active && loop->watchers[i].fd == fd) {
      loop->watchers[i].events = events;
      return PN_OK;
    }
  }
  return pn_err_set(err, PN_ERR_NOT_FOUND, "fd %d not watched", fd);
}

void pn_loop_unwatch(pn_loop_t *loop, int fd) {
  if (!loop || fd < 0) return;
  for (size_t i = 0; i < loop->watcher_len; i++) {
    if (loop->watchers[i].active && loop->watchers[i].fd == fd) {
      loop->watchers[i].active = false;
      return;
    }
  }
}

pn_timer_id_t pn_loop_add_timer(pn_loop_t *loop, uint32_t delay_ms, uint32_t interval_ms,
                                pn_timer_cb cb, void *userdata) {
  if (!loop || !cb) return 0;
  pn_timer_id_t id = loop->next_timer_id++;
  uint64_t fire = pn_now_monotonic_ms() + (uint64_t)delay_ms;
  for (size_t i = 0; i < loop->timer_len; i++) {
    if (!loop->timers[i].active) {
      loop->timers[i] = (timer_entry_t){ id, fire, interval_ms, cb, userdata, true };
      return id;
    }
  }
  if (loop->timer_len == loop->timer_cap) {
    size_t ncap = loop->timer_cap == 0 ? 16 : loop->timer_cap * 2;
    timer_entry_t *nt = (timer_entry_t *)realloc(loop->timers, ncap * sizeof(*nt));
    if (!nt) return 0;
    loop->timers = nt;
    loop->timer_cap = ncap;
  }
  loop->timers[loop->timer_len++] = (timer_entry_t){ id, fire, interval_ms, cb, userdata, true };
  return id;
}

void pn_loop_cancel_timer(pn_loop_t *loop, pn_timer_id_t id) {
  if (!loop || id == 0) return;
  for (size_t i = 0; i < loop->timer_len; i++) {
    if (loop->timers[i].active && loop->timers[i].id == id) {
      loop->timers[i].active = false;
      return;
    }
  }
}

pn_status_t pn_loop_post(pn_loop_t *loop, pn_task_cb cb, void *userdata) {
  if (!loop || !cb) return PN_ERR_INVALID_ARG;
  task_node_t *node = (task_node_t *)malloc(sizeof(*node));
  if (!node) return PN_ERR_NOMEM;
  node->cb = cb;
  node->userdata = userdata;
  node->next = NULL;

  pthread_mutex_lock(&loop->task_mu);
  if (loop->task_tail) loop->task_tail->next = node;
  else loop->task_head = node;
  loop->task_tail = node;
  pthread_mutex_unlock(&loop->task_mu);

  pn_wake_signal(loop->wake_fds[1]);
  return PN_OK;
}

static int drain_tasks(pn_loop_t *loop) {
  pthread_mutex_lock(&loop->task_mu);
  task_node_t *list = loop->task_head;
  loop->task_head = loop->task_tail = NULL;
  pthread_mutex_unlock(&loop->task_mu);

  int count = 0;
  while (list) {
    task_node_t *next = list->next;
    list->cb(loop, list->userdata);
    free(list);
    count++;
    list = next;
  }
  return count;
}

static int32_t next_timer_wait(const pn_loop_t *loop, int32_t max_wait_ms) {
  uint64_t now = pn_now_monotonic_ms();
  int32_t best = max_wait_ms;
  for (size_t i = 0; i < loop->timer_len; i++) {
    if (!loop->timers[i].active) continue;
    int32_t rem = (loop->timers[i].fire_ms <= now) ? 0
      : (int32_t)((loop->timers[i].fire_ms - now) > INT32_MAX ? INT32_MAX : (loop->timers[i].fire_ms - now));
    if (best < 0 || rem < best) best = rem;
  }
  return best;
}

static int fire_due_timers(pn_loop_t *loop) {
  uint64_t now = pn_now_monotonic_ms();
  int fired = 0;
  for (size_t i = 0; i < loop->timer_len; i++) {
    if (!loop->timers[i].active) continue;
    if (loop->timers[i].fire_ms <= now) {
      pn_timer_id_t id = loop->timers[i].id;
      pn_timer_cb cb = loop->timers[i].cb;
      void *ud = loop->timers[i].userdata;
      if (loop->timers[i].interval_ms > 0) {
        loop->timers[i].fire_ms = now + loop->timers[i].interval_ms;
      } else {
        loop->timers[i].active = false;
      }
      cb(loop, id, ud);
      fired++;
    }
  }
  return fired;
}

int pn_loop_tick(pn_loop_t *loop, int32_t max_wait_ms) {
  if (!loop) return -1;
  int dispatched = drain_tasks(loop);

  size_t active_w = 0;
  for (size_t i = 0; i < loop->watcher_len; i++) {
    if (loop->watchers[i].active) active_w++;
  }

  size_t nfds = active_w + 1;
  struct pollfd stack_pfds[64];
  int stack_fds[64];
  struct pollfd *pfds = nfds <= 64 ? stack_pfds : (struct pollfd *)malloc(nfds * sizeof(*pfds));
  int *fds = nfds <= 64 ? stack_fds : (int *)malloc(nfds * sizeof(*fds));
  if (!pfds || !fds) {
    if (pfds != stack_pfds) free(pfds);
    if (fds != stack_fds) free(fds);
    return -1;
  }

  pfds[0].fd = loop->wake_fds[0];
  pfds[0].events = POLLIN;
  pfds[0].revents = 0;
  fds[0] = loop->wake_fds[0];

  size_t k = 1;
  for (size_t i = 0; i < loop->watcher_len; i++) {
    if (!loop->watchers[i].active) continue;
    pfds[k].fd = loop->watchers[i].fd;
    pfds[k].events = 0;
    pfds[k].revents = 0;
    if (loop->watchers[i].events & PN_EV_READ) pfds[k].events |= POLLIN;
    if (loop->watchers[i].events & PN_EV_WRITE) pfds[k].events |= POLLOUT;
    fds[k] = loop->watchers[i].fd;
    k++;
  }

  int32_t wait_ms = next_timer_wait(loop, max_wait_ms);
  int r = poll(pfds, (nfds_t)k, wait_ms);
  if (r < 0 && errno != EINTR) {
    if (pfds != stack_pfds) free(pfds);
    if (fds != stack_fds) free(fds);
    return -1;
  }
  if (r > 0) {
    if (pfds[0].revents & POLLIN) {
      pn_wake_drain(loop->wake_fds[0]);
      dispatched += drain_tasks(loop);
    }
    for (size_t i = 1; i < k; i++) {
      if (pfds[i].revents == 0) continue;
      int fd = fds[i];
      int rev = 0;
      if (pfds[i].revents & (POLLIN | POLLHUP)) rev |= PN_EV_READ;
      if (pfds[i].revents & POLLOUT) rev |= PN_EV_WRITE;
      if (pfds[i].revents & (POLLERR | POLLNVAL)) rev |= PN_EV_ERR;
      /* Lookup watcher in case an earlier callback modified/unwatched it. */
      for (size_t j = 0; j < loop->watcher_len; j++) {
        if (loop->watchers[j].active && loop->watchers[j].fd == fd) {
          pn_io_cb cb = loop->watchers[j].cb;
          void *ud = loop->watchers[j].userdata;
          cb(loop, fd, rev, ud);
          dispatched++;
          break;
        }
      }
    }
  }
  dispatched += fire_due_timers(loop);
  if (pfds != stack_pfds) free(pfds);
  if (fds != stack_fds) free(fds);
  return dispatched;
}

pn_status_t pn_loop_run(pn_loop_t *loop, const pn_cancel_t *cancel) {
  if (!loop) return PN_ERR_INVALID_ARG;
  atomic_store(&loop->stop_flag, false);
  atomic_store(&loop->running, true);
  while (!atomic_load(&loop->stop_flag)) {
    if (pn_cancel_is_set(cancel)) {
      atomic_store(&loop->running, false);
      return PN_ERR_CANCELLED;
    }
    int r = pn_loop_tick(loop, cancel ? 25 : 250);
    if (r < 0) {
      atomic_store(&loop->running, false);
      return PN_ERR_IO;
    }
  }
  atomic_store(&loop->running, false);
  return PN_OK;
}

void pn_loop_stop(pn_loop_t *loop) {
  if (!loop) return;
  atomic_store(&loop->stop_flag, true);
  pn_wake_signal(loop->wake_fds[1]);
}

size_t pn_loop_watcher_count(const pn_loop_t *loop) {
  if (!loop) return 0;
  size_t c = 0;
  for (size_t i = 0; i < loop->watcher_len; i++) if (loop->watchers[i].active) c++;
  return c;
}

size_t pn_loop_timer_count(const pn_loop_t *loop) {
  if (!loop) return 0;
  size_t c = 0;
  for (size_t i = 0; i < loop->timer_len; i++) if (loop->timers[i].active) c++;
  return c;
}
