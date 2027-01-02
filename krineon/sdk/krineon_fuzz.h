/* krineon_fuzz.h — Zero-boilerplate composable runtime SDK for AI-authored harnesses & probes (Krineon v2.4).
 *
 * Automatically on the include path for `krineon probe`, `krineon run-experiment`, and `krineon probe --promote`.
 *
 * Building blocks the AI controls directly inside its bespoke harness:
 *   1. Cursor & boundary-biased slicing (`kr_cursor_t`, `kr_u8/16/32/64`, `kr_int_edge`, `kr_str`, `kr_bytes`)
 *   2. 16-bit OOM fault injection (`--with-oom-inject`: `kr_oom_plan_from_cursor`, `kr_oom_arm`, `kr_oom_disarm`)
 *   3. Input-steered thread preemption (`--with-sched-fuzz`: `kr_sched_plan_from_cursor`, `kr_run_two_threads`)
 *   4. Syscall / I/O / NTP clock faults (`--with-io-faults`: `kr_io_plan_from_cursor`, `kr_io_arm`, `kr_io_disarm`)
 *   5. Checksum helpers for structure-aware `LLVMFuzzerCustomMutator` (`kr_crc32`, `kr_adler32`)
 *   6. In-process desocketing helpers (`kr_memfd_from_bytes`, `kr_socketpair_feed`, `kr_chunked_feed`)
 *   7. Silent-corruption invariant assertion (`kr_assert_invariant`)
 */
#ifndef KRINEON_FUZZ_H
#define KRINEON_FUZZ_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- 1. Byte Cursor & Exact-Size ASan-Tight Slicing ---- */
typedef struct kr_cursor {
    const uint8_t *cur;
    size_t left;
    void **allocs;
    size_t nallocs;
    size_t cap;
} kr_cursor_t;

static inline void kr_cursor_init(kr_cursor_t *c, const uint8_t *data, size_t size) {
    c->cur = data;
    c->left = size;
    c->allocs = NULL;
    c->nallocs = 0;
    c->cap = 0;
}

static inline void kr_cursor_track(kr_cursor_t *c, void *ptr) {
    if (!ptr) return;
    if (c->nallocs >= c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 64;
        void **narr = (void **)realloc(c->allocs, ncap * sizeof(void *));
        if (!narr) return;
        c->allocs = narr;
        c->cap = ncap;
    }
    c->allocs[c->nallocs++] = ptr;
}

static inline void kr_cursor_cleanup(kr_cursor_t *c) {
    for (size_t i = 0; i < c->nallocs; i++) free(c->allocs[i]);
    free(c->allocs);
    c->allocs = NULL;
    c->nallocs = 0;
    c->cap = 0;
}

static inline uint8_t kr_u8(kr_cursor_t *c) {
    if (!c->left) return 0;
    uint8_t v = *c->cur++;
    c->left--;
    return v;
}

static inline uint16_t kr_u16(kr_cursor_t *c) {
    uint16_t hi = kr_u8(c);
    uint16_t lo = kr_u8(c);
    return (uint16_t)((hi << 8) | lo);
}

static inline uint32_t kr_u32(kr_cursor_t *c) {
    uint32_t a = kr_u16(c);
    uint32_t b = kr_u16(c);
    return (a << 16) | b;
}

static inline uint64_t kr_u64(kr_cursor_t *c) {
    uint64_t a = kr_u32(c);
    uint64_t b = kr_u32(c);
    return (a << 32) | b;
}

static inline size_t kr_choose(kr_cursor_t *c, size_t bound) {
    return bound ? ((size_t)kr_u8(c) % bound) : 0;
}

static inline long long kr_int_edge(kr_cursor_t *c) {
    static const long long edges[] = {
        0, 1, -1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000,
        0x7ffffffeLL, 0x7fffffffLL, 0x80000000LL, 0xffffffffLL, 0x100000000LL
    };
    uint8_t tag = kr_u8(c);
    if (tag < 0xa0) return (long long)tag - 0x20;
    if (tag < 0xe0) return edges[tag % (sizeof(edges) / sizeof(edges[0]))];
    return (long long)(int32_t)kr_u32(c);
}

static inline uint8_t *kr_bytes(kr_cursor_t *c, size_t *out_len) {
    size_t n = kr_u8(c);
    if (n > c->left) n = c->left;
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    if (!buf) { *out_len = 0; return NULL; }
    if (n) memcpy(buf, c->cur, n);
    c->cur += n;
    c->left -= n;
    kr_cursor_track(c, buf);
    *out_len = n;
    return buf;
}

static inline char *kr_str(kr_cursor_t *c) {
    size_t n = kr_u8(c);
    if (n > c->left) n = c->left;
    char *s = (char *)malloc(n + 1);
    if (!s) return NULL;
    if (n) memcpy(s, c->cur, n);
    s[n] = '\0';
    c->cur += n;
    c->left -= n;
    kr_cursor_track(c, s);
    return s;
}

/* ---- 2. OOM Fault Injection Runtime Hooks (--with-oom-inject) ---- */
void kr_oom_set(int fail_at, unsigned char mask) __attribute__((weak));
void kr_oom_arm(void) __attribute__((weak));
void kr_oom_disarm(void) __attribute__((weak));
void krineon_disarm_faults(void) __attribute__((weak));

static inline void kr_disarm_all_faults(void) {
    if (krineon_disarm_faults) krineon_disarm_faults();
    else {
        if (kr_oom_disarm) kr_oom_disarm();
    }
}

#ifdef __cplusplus
struct kr_scoped_faults_guard {
    ~kr_scoped_faults_guard() { kr_disarm_all_faults(); }
};
#define KR_SCOPED_FAULTS() kr_scoped_faults_guard _kr_scoped_guard_inst
#else
static inline void kr_scoped_faults_cleanup(int *unused) {
    (void)unused;
    kr_disarm_all_faults();
}
#define KR_SCOPED_FAULTS() int _kr_scoped_guard_inst __attribute__((cleanup(kr_scoped_faults_cleanup))) = 0; (void)_kr_scoped_guard_inst
#endif

static inline void kr_oom_plan_from_cursor(kr_cursor_t *c) {
    if (!kr_oom_set) return;
    int seq = (int)kr_u16(c);
    unsigned char mask = kr_u8(c);
    kr_oom_set(seq, mask ? mask : 1);
}

/* ---- 3. Syscall / I/O / Clock Fault Injection Hooks (--with-io-faults) ---- */
void kr_io_set(int fail_at, int mode) __attribute__((weak));
void kr_io_arm(void) __attribute__((weak));
void kr_io_disarm(void) __attribute__((weak));
enum {
    KR_IO_PARTIAL_1B = 0,
    KR_IO_EINTR = 1,
    KR_IO_EAGAIN = 2,
    KR_IO_EMFILE = 3,
    KR_IO_CLOCK_BACK_1H = 4,
    KR_IO_CLOCK_FWD_1D = 5
};
static inline void kr_io_plan_from_cursor(kr_cursor_t *c) {
    if (!kr_io_set) return;
    int seq = (int)kr_u8(c);
    int mode = (int)(kr_u8(c) % 6);
    kr_io_set(seq, mode);
}

/* ---- 4. Deterministic Thread Preemption Hooks (--with-sched-fuzz) ---- */
void kr_sched_set(const uint8_t *plan, size_t len) __attribute__((weak));
void kr_sched_arm(void) __attribute__((weak));
void kr_sched_disarm(void) __attribute__((weak));
static inline void kr_sched_plan_from_cursor(kr_cursor_t *c) {
    if (!kr_sched_set) return;
    size_t n = c->left > 16 ? 16 : c->left;
    kr_sched_set(c->cur, n);
    c->cur += n;
    c->left -= n;
}

/* ---- 5. Checksum Helpers for Structure-Aware CustomMutators ---- */
static inline uint32_t kr_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1u)));
        }
    }
    return ~crc;
}

static inline uint32_t kr_adler32(const uint8_t *data, size_t len) {
    uint32_t s1 = 1, s2 = 0;
    for (size_t i = 0; i < len; i++) {
        s1 = (s1 + data[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    return (s2 << 16) | s1;
}

/* ---- 6. In-Process Desocketing Helpers (30,000+ exec/s daemon fuzzing) ---- */
static inline int kr_memfd_from_bytes(const uint8_t *data, size_t len) {
#if defined(__linux__) && defined(SYS_memfd_create)
    int fd = (int)syscall(SYS_memfd_create, "krineon-inmem", 1U /* MFD_CLOEXEC */);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
#else
    (void)data; (void)len;
    errno = ENOSYS;
    return -1;
#endif
}

struct kr_sp_feeder_arg {
    int fd;
    uint8_t *buf;
    size_t len;
};

static void *kr_sp_feeder_thread(void *arg) {
    struct kr_sp_feeder_arg *a = (struct kr_sp_feeder_arg *)arg;
    int fl = fcntl(a->fd, F_GETFL, 0);
    if (fl >= 0) fcntl(a->fd, F_SETFL, fl & ~O_NONBLOCK);
    size_t off = 0;
    while (off < a->len) {
        ssize_t w = send(a->fd, a->buf + off, a->len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (w == 0) break;
        off += (size_t)w;
    }
    shutdown(a->fd, SHUT_WR);
    close(a->fd);
    free(a->buf);
    free(a);
    return NULL;
}

/* Feed `data[0..len)` into an in-process UNIX socketpair without silent SO_SNDBUF truncation.
 * Returns exact bytes queued/scheduled (`(ssize_t)len` on full delivery, or `< 0` on error).
 * When `len` exceeds the immediate non-blocking socket buffer and `write_fd == NULL`, spawns a
 * detached feeder thread so multi-megabyte streams deliver completely while `read_fd` is drained. */
static inline ssize_t kr_socketpair_feed(const uint8_t *data, size_t len, int *read_fd, int *write_fd) {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    int fl0 = fcntl(sv[0], F_GETFL, 0);
    int fl1 = fcntl(sv[1], F_GETFL, 0);
    if (write_fd && fl0 >= 0) fcntl(sv[0], F_SETFL, fl0 | O_NONBLOCK);
    if (fl1 >= 0) fcntl(sv[1], F_SETFL, fl1 | O_NONBLOCK);
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(sv[1], data + off, len - off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
    *read_fd = sv[0];
    if (write_fd) {
        *write_fd = sv[1];
        return (ssize_t)off;
    }
    if (off < len) {
        /* Remaining payload exceeds SO_SNDBUF: hand off to a detached feeder thread so 0 bytes are dropped. */
        size_t rem = len - off;
        struct kr_sp_feeder_arg *a = (struct kr_sp_feeder_arg *)malloc(sizeof(*a));
        uint8_t *copy = a ? (uint8_t *)malloc(rem) : NULL;
        if (a && copy) {
            memcpy(copy, data + off, rem);
            a->fd = sv[1];
            a->buf = copy;
            a->len = rem;
            pthread_t tid;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&tid, &attr, kr_sp_feeder_thread, a) == 0) {
                pthread_attr_destroy(&attr);
                return (ssize_t)len;
            }
            pthread_attr_destroy(&attr);
            free(copy);
            free(a);
        } else {
            free(copy);
            free(a);
        }
    }
    shutdown(sv[1], SHUT_WR);
    close(sv[1]);
    return (ssize_t)off;
}

static inline ssize_t kr_chunked_feed(int fd, const uint8_t *data, size_t len, size_t chunk_size) {
    if (chunk_size == 0) chunk_size = 1;
    size_t off = 0;
    while (off < len) {
        size_t step = (len - off < chunk_size) ? (len - off) : chunk_size;
        ssize_t w = write(fd, data + off, step);
        if (w <= 0) return (off > 0) ? (ssize_t)off : -1;
        off += (size_t)w;
    }
    return (ssize_t)off;
}

/* Optional wire-replay dump when KRINEON_EXPORT_WIRE_PATH is set */
static inline void kr_export_wire_replay(const uint8_t *wire, size_t len) {
    const char *path = getenv("KRINEON_EXPORT_WIRE_PATH");
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "wb");
    if (f) {
        if (len) (void)fwrite(wire, 1, len, f);
        fclose(f);
    }
}

/* ---- 7. Silent-Corruption Invariant Assertion ---- */
#define kr_assert_invariant(cond, msg)                                                           \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            fprintf(stderr, "KRINEON_INVARIANT_VIOLATION at %s:%d: %s\n", __FILE__, __LINE__,    \
                    (msg));                                                                      \
            abort();                                                                             \
        }                                                                                        \
    } while (0)

/* ---- 8. Fail-Then-Reuse Rollback Resource-Leak Snapshot (v3.1) ---- */
typedef struct kr_resource_snapshot {
    int fd_count;
    int vma_count;
} kr_resource_snapshot_t;

static inline int kr_count_open_fds(void) {
#ifdef __linux__
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') count++;
    }
    closedir(d);
    /* Subtract 1 for the opendir() descriptor itself */
    return count > 0 ? (count - 1) : 0;
#else
    return -1;
#endif
}

static inline int kr_count_vmas(void) {
#ifdef __linux__
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    int count = 0;
    int ch;
    while ((ch = fgetc(f)) != EOF) {
        if (ch == '\n') count++;
    }
    fclose(f);
    return count;
#else
    return -1;
#endif
}

static inline void kr_snapshot_fds_and_vmas(kr_resource_snapshot_t *out) {
    if (!out) return;
    out->fd_count = kr_count_open_fds();
    out->vma_count = kr_count_vmas();
}

static inline void kr_assert_rollback_clean(const kr_resource_snapshot_t *before, const char *msg) {
    if (!before) return;
    kr_resource_snapshot_t after;
    kr_snapshot_fds_and_vmas(&after);
    if ((before->fd_count >= 0 && after.fd_count > before->fd_count) ||
        (before->vma_count >= 0 && after.vma_count > before->vma_count)) {
        fprintf(stderr,
                "KRINEON_ROLLBACK_LEAK: %s (fds %d->%d, vmas %d->%d)\n",
                msg ? msg : "resource leaked across failed call",
                before->fd_count, after.fd_count, before->vma_count, after.vma_count);
        abort();
    }
}

/* ---- 9. Lock-Free Spin-Barrier & Atomic Symlink-Swap (RENAME_EXCHANGE) (v3.1) ---- */
typedef struct kr_race_barrier {
    volatile int waiting;
    volatile int epoch;
    int parties;
} kr_race_barrier_t;

static inline void kr_race_barrier_init(kr_race_barrier_t *b, int parties) {
    if (!b) return;
    b->waiting = 0;
    b->epoch = 0;
    b->parties = (parties < 2) ? 2 : (parties > 8 ? 8 : parties);
}

static inline void kr_race_barrier_wait(kr_race_barrier_t *b) {
    if (!b) return;
    int my_epoch = __atomic_load_n(&b->epoch, __ATOMIC_ACQUIRE);
    if (__atomic_add_fetch(&b->waiting, 1, __ATOMIC_ACQ_REL) == b->parties) {
        __atomic_store_n(&b->waiting, 0, __ATOMIC_RELAXED);
        __atomic_add_fetch(&b->epoch, 1, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&b->epoch, __ATOMIC_ACQUIRE) == my_epoch) {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#elif defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
        }
    }
}

static inline int kr_renameat2_exchange(int dirfd1, const char *p1, int dirfd2, const char *p2) {
#if defined(__linux__) && defined(SYS_renameat2)
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif
    return (int)syscall(SYS_renameat2, dirfd1, p1, dirfd2, p2, (unsigned int)RENAME_EXCHANGE);
#else
    (void)dirfd1; (void)p1; (void)dirfd2; (void)p2;
    errno = ENOSYS;
    return -1;
#endif
}

static inline unsigned int kr_renameat2_exchange_loop(
    const char *path_a,
    const char *path_b,
    volatile int *stop_flag,
    unsigned int max_iters
) {
    unsigned int swaps = 0;
    for (unsigned int i = 0; max_iters == 0 || i < max_iters; i++) {
        if (stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) break;
        if (kr_renameat2_exchange(AT_FDCWD, path_a, AT_FDCWD, path_b) == 0) {
            swaps++;
        }
    }
    return swaps;
}

/* ---- 10. Unzeroed-Pool / Buffer-Reuse Cross-Tenant Canary Check (v3.1) ---- */
static inline void kr_assert_no_pool_canary_leak(
    const uint8_t *buf,
    size_t len,
    const uint8_t *canary,
    size_t canary_len,
    const char *msg
) {
    if (!buf || !canary || canary_len == 0 || len < canary_len) return;
    for (size_t i = 0; i + canary_len <= len; i++) {
        if (memcmp(buf + i, canary, canary_len) == 0) {
            fprintf(stderr,
                    "KRINEON_UNZEROED_POOL_LEAK at offset %zu: %s\n",
                    i, msg ? msg : "prior tenant canary survived pool/arena reuse");
            abort();
        }
    }
}

#define KR_ASSERT_POOL_ZEROED(buf, len, canary, canary_len) \
    kr_assert_no_pool_canary_leak((const uint8_t *)(buf), (size_t)(len), (const uint8_t *)(canary), (size_t)(canary_len), #buf " leaked prior tenant canary")

#ifdef __cplusplus
}
#endif
#endif /* KRINEON_FUZZ_H */
