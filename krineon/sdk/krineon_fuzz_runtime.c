/* krineon_fuzz_runtime.c — Composable OOM, I/O/Clock, and Thread-Preemption runtime wrappers for krineon_fuzz.h. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef KRINEON_OOM_INJECT
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);
extern int __real_posix_memalign(void **, size_t, size_t);
extern void *__real_aligned_alloc(size_t, size_t);
extern void *__real_valloc(size_t);

static int kr_oom_armed_flag = 0;
static int kr_oom_seq = 0;
static int kr_oom_fail_at = 0;
static unsigned char kr_oom_mask = 1;

void kr_oom_set(int fail_at, unsigned char mask) {
    kr_oom_seq = 0;
    kr_oom_fail_at = fail_at;
    kr_oom_mask = mask ? mask : 1;
}
void kr_oom_arm(void) { kr_oom_seq = 0; kr_oom_armed_flag = 1; }
void kr_oom_disarm(void) { kr_oom_armed_flag = 0; kr_oom_seq = 0; }

static int kr_oom_hit(void) {
    if (!kr_oom_armed_flag || kr_oom_fail_at <= 0) return 0;
    int s = ++kr_oom_seq;
    if (s < kr_oom_fail_at || s >= kr_oom_fail_at + 8) return 0;
    return (kr_oom_mask >> (s - kr_oom_fail_at)) & 1;
}

void *__wrap_malloc(size_t n) { return kr_oom_hit() ? NULL : __real_malloc(n); }
void *__wrap_calloc(size_t c, size_t n) { return kr_oom_hit() ? NULL : __real_calloc(c, n); }
void *__wrap_realloc(void *p, size_t n) { return kr_oom_hit() ? NULL : __real_realloc(p, n); }
int __wrap_posix_memalign(void **m, size_t a, size_t s) { return kr_oom_hit() ? ENOMEM : __real_posix_memalign(m, a, s); }
void *__wrap_aligned_alloc(size_t a, size_t s) { if (kr_oom_hit()) { errno = ENOMEM; return NULL; } return __real_aligned_alloc(a, s); }
void *__wrap_valloc(size_t s) { if (kr_oom_hit()) { errno = ENOMEM; return NULL; } return __real_valloc(s); }
#endif

#ifdef KRINEON_IO_FAULT_INJECT
extern ssize_t __real_read(int, void *, size_t);
extern ssize_t __real_write(int, const void *, size_t);
extern ssize_t __real_recv(int, void *, size_t, int);
extern ssize_t __real_send(int, const void *, size_t, int);
extern int __real_open(const char *, int, ...);
extern int __real_openat(int, const char *, int, ...);
extern int __real_accept(int, struct sockaddr *, socklen_t *);
extern int __real_clock_gettime(clockid_t, struct timespec *);

static int kr_io_armed_flag = 0;
static int kr_io_seq_cnt = 0;
static int kr_io_target = 0;
static int kr_io_mode_val = 0;

void kr_io_set(int fail_at, int mode) {
    kr_io_seq_cnt = 0;
    kr_io_target = fail_at;
    kr_io_mode_val = mode;
}
void kr_io_arm(void) {
    kr_io_seq_cnt = 0;
    const char *es = getenv("KRINEON_IO_FAULT_SEQ");
    const char *em = getenv("KRINEON_IO_FAULT_MODE");
    if (kr_io_target <= 0 && es && es[0]) kr_io_target = atoi(es);
    if (em && em[0]) kr_io_mode_val = atoi(em);
    kr_io_armed_flag = 1;
}
void kr_io_disarm(void) { kr_io_armed_flag = 0; kr_io_seq_cnt = 0; }

static int kr_io_trigger(void) {
    if (!kr_io_armed_flag) {
        const char *es = getenv("KRINEON_IO_FAULT_SEQ");
        if (!es || !es[0]) return 0;
        kr_io_target = atoi(es);
        const char *em = getenv("KRINEON_IO_FAULT_MODE");
        if (em && em[0]) kr_io_mode_val = atoi(em);
        kr_io_armed_flag = 1;
    }
    return kr_io_target > 0 && (++kr_io_seq_cnt == kr_io_target);
}

ssize_t __wrap_read(int fd, void *buf, size_t n) {
    if (fd > 2 && kr_io_trigger()) {
        if (kr_io_mode_val == 0 && n > 1) return __real_read(fd, buf, 1);
        if (kr_io_mode_val == 1) { errno = EINTR; return -1; }
        if (kr_io_mode_val == 2) { errno = EAGAIN; return -1; }
    }
    return __real_read(fd, buf, n);
}
ssize_t __wrap_write(int fd, const void *buf, size_t n) {
    if (fd > 2 && kr_io_trigger()) {
        if (kr_io_mode_val == 0 && n > 1) return __real_write(fd, buf, 1);
        if (kr_io_mode_val == 1) { errno = EINTR; return -1; }
        if (kr_io_mode_val == 2) { errno = EAGAIN; return -1; }
    }
    return __real_write(fd, buf, n);
}
ssize_t __wrap_recv(int fd, void *buf, size_t n, int flags) {
    if (kr_io_trigger()) {
        if (kr_io_mode_val == 0 && n > 1) return __real_recv(fd, buf, 1, flags);
        if (kr_io_mode_val == 1) { errno = EINTR; return -1; }
        if (kr_io_mode_val == 2) { errno = EAGAIN; return -1; }
    }
    return __real_recv(fd, buf, n, flags);
}
ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    if (kr_io_trigger()) {
        if (kr_io_mode_val == 0 && n > 1) return __real_send(fd, buf, 1, flags);
        if (kr_io_mode_val == 1) { errno = EINTR; return -1; }
        if (kr_io_mode_val == 2) { errno = EAGAIN; return -1; }
    }
    return __real_send(fd, buf, n, flags);
}
int __wrap_open(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap); }
    if (kr_io_trigger() && kr_io_mode_val == 3) { errno = EMFILE; return -1; }
    return (flags & O_CREAT) ? __real_open(p, flags, mode) : __real_open(p, flags);
}
int __wrap_openat(int dirfd, const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap); }
    if (kr_io_trigger() && kr_io_mode_val == 3) { errno = EMFILE; return -1; }
    return (flags & O_CREAT) ? __real_openat(dirfd, p, flags, mode) : __real_openat(dirfd, p, flags);
}
int __wrap_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    if (kr_io_trigger()) { errno = (kr_io_mode_val == 3) ? EMFILE : EINTR; return -1; }
    return __real_accept(fd, addr, len);
}
int __wrap_clock_gettime(clockid_t clk, struct timespec *tp) {
    int rc = __real_clock_gettime(clk, tp);
    if (rc == 0 && tp && kr_io_trigger()) {
        if (kr_io_mode_val == 4 && clk == CLOCK_REALTIME) tp->tv_sec -= 3600;
        else if (kr_io_mode_val == 5 && clk == CLOCK_REALTIME) tp->tv_sec += 86400;
    }
    return rc;
}
#endif

#ifdef KRINEON_SCHED_FUZZ
#include <pthread.h>
#include <sched.h>
extern int __real_pthread_mutex_lock(pthread_mutex_t *);
extern int __real_pthread_mutex_unlock(pthread_mutex_t *);
extern int __real_pthread_rwlock_rdlock(pthread_rwlock_t *);
extern int __real_pthread_rwlock_wrlock(pthread_rwlock_t *);
extern int __real_pthread_rwlock_unlock(pthread_rwlock_t *);
extern int __real_pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
extern int __real_pthread_cond_signal(pthread_cond_t *);
extern int __real_pthread_cond_broadcast(pthread_cond_t *);

static volatile int kr_sched_armed_flag = 0;
static uint8_t kr_sched_plan_buf[16];
static size_t kr_sched_plan_len = 0;
static unsigned kr_sched_idx = 0;

void kr_sched_set(const uint8_t *plan, size_t len) {
    if (len > sizeof(kr_sched_plan_buf)) len = sizeof(kr_sched_plan_buf);
    if (plan && len) memcpy(kr_sched_plan_buf, plan, len);
    kr_sched_plan_len = len;
    kr_sched_idx = 0;
}
void kr_sched_arm(void) { kr_sched_armed_flag = 1; }
void kr_sched_disarm(void) { kr_sched_armed_flag = 0; }

static void kr_sched_yield_point(void) {
    if (!kr_sched_armed_flag || kr_sched_plan_len == 0) return;
    unsigned i = __sync_fetch_and_add(&kr_sched_idx, 1u);
    uint8_t b = kr_sched_plan_buf[i % kr_sched_plan_len];
    if (b & 1) sched_yield();
    if (b & 2) { struct timespec ts = {0, (long)((b >> 2) * 1000L)}; nanosleep(&ts, NULL); }
}

int __wrap_pthread_mutex_lock(pthread_mutex_t *m) { kr_sched_yield_point(); return __real_pthread_mutex_lock(m); }
int __wrap_pthread_mutex_unlock(pthread_mutex_t *m) { int r = __real_pthread_mutex_unlock(m); kr_sched_yield_point(); return r; }
int __wrap_pthread_rwlock_rdlock(pthread_rwlock_t *l) { kr_sched_yield_point(); return __real_pthread_rwlock_rdlock(l); }
int __wrap_pthread_rwlock_wrlock(pthread_rwlock_t *l) { kr_sched_yield_point(); return __real_pthread_rwlock_wrlock(l); }
int __wrap_pthread_rwlock_unlock(pthread_rwlock_t *l) { int r = __real_pthread_rwlock_unlock(l); kr_sched_yield_point(); return r; }
int __wrap_pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) { kr_sched_yield_point(); return __real_pthread_cond_wait(c, m); }
int __wrap_pthread_cond_signal(pthread_cond_t *c) { kr_sched_yield_point(); return __real_pthread_cond_signal(c); }
int __wrap_pthread_cond_broadcast(pthread_cond_t *c) { kr_sched_yield_point(); return __real_pthread_cond_broadcast(c); }
#endif

/* Unified fault disarm: always clears OOM + I/O + Sched flags so persistent fuzz iterations never leak arming. */
void krineon_disarm_faults(void) {
#ifdef KRINEON_OOM_INJECT
    kr_oom_disarm();
#endif
#ifdef KRINEON_IO_FAULT_INJECT
    kr_io_disarm();
#endif
#ifdef KRINEON_SCHED_FUZZ
    kr_sched_disarm();
#endif
}

#ifdef KRINEON_LIBFUZZER_NATIVE
extern int __real_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int __wrap_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    int rc = __real_LLVMFuzzerTestOneInput(data, size);
    krineon_disarm_faults();
    return rc;
}
#endif
