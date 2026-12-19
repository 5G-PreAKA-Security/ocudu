/* presec_perf.h - user-space cycle and instruction counters of the calling thread (Linux perf_event_open).
 * Canonical copy: presec/src/presec_perf.h (synced into the three stacks with presec_crypto.c).
 *
 * One group {cycles, instructions}, user space only. Two read methods:
 *   rdpmc: the counters' mmap pages allow user-space rdpmc (cap_user_rdpmc), ~tens of ns per read;
 *   read:  read() of the group fd, a system call (~1 us).
 * Used by presec_crypto.c for the in-situ counters (A.6.1) and by tools/crypto_bench (A.6.2).
 * Needs kernel.perf_event_paranoid <= 2 or root / CAP_PERFMON. Header-only. On other platforms (not Linux
 * x86) presec_perf_open() fails and the counters are reported as unavailable. */
#ifndef PRESEC_PERF_H
#define PRESEC_PERF_H

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))

#include <linux/perf_event.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef struct {
  int fd[2]; /* cycles (leader), instructions */
  struct perf_event_mmap_page *pg[2];
  int rdpmc_ok;
  int ok;
} presec_perf_t;

typedef struct {
  uint64_t cycles, instructions;
} presec_perf_val_t;

static inline int presec_perf_open1(uint64_t config, int group_fd)
{
  struct perf_event_attr a;
  memset(&a, 0, sizeof(a));
  a.size = sizeof(a);
  a.type = PERF_TYPE_HARDWARE;
  a.config = config;
  a.exclude_kernel = 1;
  a.exclude_hv = 1;
  a.disabled = group_fd < 0;
  a.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
  return (int)syscall(SYS_perf_event_open, &a, 0, -1, group_fd, 0);
}

/* returns 0 if the counters are running (p->ok), -1 otherwise */
static inline int presec_perf_open(presec_perf_t *p)
{
  long pagesz = sysconf(_SC_PAGESIZE);
  int i;
  memset(p, 0, sizeof(*p));
  p->fd[0] = presec_perf_open1(PERF_COUNT_HW_CPU_CYCLES, -1);
  if (p->fd[0] < 0)
    return -1;
  p->fd[1] = presec_perf_open1(PERF_COUNT_HW_INSTRUCTIONS, p->fd[0]);
  if (p->fd[1] < 0) {
    close(p->fd[0]);
    return -1;
  }
  p->rdpmc_ok = 1;
  for (i = 0; i < 2; i++) {
    void *m = mmap(NULL, (size_t)pagesz, PROT_READ, MAP_SHARED, p->fd[i], 0);
    p->pg[i] = m == MAP_FAILED ? NULL : (struct perf_event_mmap_page *)m;
    if (!p->pg[i] || !p->pg[i]->cap_user_rdpmc)
      p->rdpmc_ok = 0;
  }
  ioctl(p->fd[0], PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP);
  ioctl(p->fd[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
  p->ok = 1;
  return 0;
}

static inline void presec_perf_close(presec_perf_t *p)
{
  long pagesz = sysconf(_SC_PAGESIZE);
  int i;
  for (i = 0; i < 2; i++) {
    if (p->pg[i])
      munmap(p->pg[i], (size_t)pagesz);
    if (p->ok)
      close(p->fd[i]);
  }
  memset(p, 0, sizeof(*p));
}

/* read(): group {nr, time_enabled, time_running, cycles, instructions}; -1 if multiplexed or failed */
static inline int presec_perf_read(const presec_perf_t *p, presec_perf_val_t *v)
{
  uint64_t buf[5];
  if (!p->ok || read(p->fd[0], buf, sizeof(buf)) != (ssize_t)sizeof(buf) || buf[0] != 2 || buf[1] != buf[2])
    return -1;
  v->cycles = buf[3];
  v->instructions = buf[4];
  return 0;
}

static inline uint64_t presec_rdpmc(uint32_t c)
{
  uint32_t lo, hi;
  __asm__ volatile("rdpmc" : "=a"(lo), "=d"(hi) : "c"(c));
  return ((uint64_t)hi << 32) | lo;
}

/* rdpmc through the mmap page (kernel Documentation: perf_event_mmap_page seqlock) */
static inline int presec_perf_rdpmc1(const struct perf_event_mmap_page *pg, uint64_t *out)
{
  uint32_t seq, idx;
  uint64_t count;
  int64_t pmc;
  do {
    seq = pg->lock;
    __asm__ volatile("" ::: "memory");
    idx = pg->index;
    count = (uint64_t)pg->offset;
    if (!idx)
      return -1;
    pmc = (int64_t)presec_rdpmc(idx - 1);
    pmc <<= 64 - pg->pmc_width;
    pmc >>= 64 - pg->pmc_width;
    count += (uint64_t)pmc;
    __asm__ volatile("" ::: "memory");
  } while (pg->lock != seq);
  *out = count;
  return 0;
}

static inline int presec_perf_read_rdpmc(const presec_perf_t *p, presec_perf_val_t *v)
{
  if (!p->ok || !p->rdpmc_ok)
    return -1;
  if (presec_perf_rdpmc1(p->pg[0], &v->cycles) != 0 || presec_perf_rdpmc1(p->pg[1], &v->instructions) != 0)
    return -1;
  return 0;
}

#else /* no perf counters on this platform */
#include <stdint.h>
#include <string.h>
typedef struct {
  int ok, rdpmc_ok;
} presec_perf_t;
typedef struct {
  uint64_t cycles, instructions;
} presec_perf_val_t;
static inline int presec_perf_open(presec_perf_t *p) { memset(p, 0, sizeof(*p)); return -1; }
static inline void presec_perf_close(presec_perf_t *p) { (void)p; }
static inline int presec_perf_read(const presec_perf_t *p, presec_perf_val_t *v) { (void)p; (void)v; return -1; }
static inline int presec_perf_read_rdpmc(const presec_perf_t *p, presec_perf_val_t *v) { (void)p; (void)v; return -1; }
#endif

#endif /* PRESEC_PERF_H */
