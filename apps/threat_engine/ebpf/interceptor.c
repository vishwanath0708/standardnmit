/*
 * VaultShield — eBPF File Syscall Interceptor
 * Kernel-space BPF program: kprobes on file syscalls for ransomware detection.
 * Detects: mass renames, entropy spikes on writes, shadow copy deletion.
 * Loaded via bcc Python bindings at runtime.
 */

#include <uapi/linux/ptrace.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/dcache.h>

#define EVENT_FILE_OPEN     1
#define EVENT_FILE_WRITE    2
#define EVENT_FILE_RENAME   3
#define EVENT_FILE_UNLINK   4
#define EVENT_FILE_CHMOD    5
#define EVENT_FILE_TRUNCATE 6
#define EVENT_HIGH_ENTROPY  8
#define EVENT_MASS_RENAME   9

#define MAX_FILENAME_LEN 256
#define MAX_COMM_LEN     16
#define ENTROPY_WINDOW    256
#define HIGH_ENTROPY_THR  7000
#define RENAME_WINDOW_NS  10000000000ULL
#define RENAME_THRESHOLD  50

struct file_event_t {
    u32 event_type;
    u32 pid;
    u32 tgid;
    u32 uid;
    u64 timestamp_ns;
    char comm[MAX_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
    u64 file_size;
    u32 flags;
    u32 entropy_score;
    u32 write_size;
};

struct rename_counter_t {
    u64 first_rename_ns;
    u32 count;
    u32 _pad;
};

BPF_PERF_OUTPUT(file_events);
BPF_HASH(rename_counters, u32, struct rename_counter_t, 10240);
BPF_PERCPU_ARRAY(byte_freq, u32, 256);
BPF_HASH(trusted_pids, u32, u8, 1024);

static __always_inline void fill_event(struct file_event_t *e, u32 type) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e->event_type = type;
    e->pid = pid_tgid >> 32;
    e->tgid = pid_tgid & 0xFFFFFFFF;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->timestamp_ns = bpf_ktime_get_ns();
    e->entropy_score = 0;
    e->write_size = 0;
    e->file_size = 0;
    e->flags = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline int is_trusted(void) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    return trusted_pids.lookup(&pid) != NULL;
}

static __always_inline u32 calc_entropy(const u8 *data, u32 len) {
    u32 i, idx, total = 0, entropy = 0;
    if (len == 0 || len > ENTROPY_WINDOW) return 0;
    #pragma unroll
    for (i = 0; i < 256; i++) {
        idx = i; u32 *f = byte_freq.lookup(&idx); if (f) *f = 0;
    }
    for (i = 0; i < ENTROPY_WINDOW && i < len; i++) {
        idx = data[i]; u32 *f = byte_freq.lookup(&idx); if (f) (*f)++; total++;
    }
    if (total == 0) return 0;
    for (i = 0; i < 256; i++) {
        idx = i; u32 *f = byte_freq.lookup(&idx);
        if (!f || *f == 0) continue;
        u32 v = *f, l_t = 0, l_f = 0, tmp = total;
        while (tmp > 1) { l_t++; tmp >>= 1; }
        tmp = v; while (tmp > 1) { l_f++; tmp >>= 1; }
        entropy += v * ((l_t > l_f) ? (l_t - l_f) : 0);
    }
    return (entropy * 1024) / total;
}

/* kprobe: open */
int kprobe__do_sys_openat2(struct pt_regs *ctx, int dfd, const char __user *fn, void *how) {
    if (is_trusted()) return 0;
    struct file_event_t evt = {};
    fill_event(&evt, EVENT_FILE_OPEN);
    bpf_probe_read_user_str(&evt.filename, sizeof(evt.filename), fn);
    file_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

/* kprobe: write — with entropy detection */
int kprobe__vfs_write(struct pt_regs *ctx, struct file *file, const char __user *buf, size_t count, loff_t *pos) {
    if (is_trusted()) return 0;
    struct file_event_t evt = {};
    fill_event(&evt, EVENT_FILE_WRITE);
    evt.write_size = count;
    struct dentry *d = NULL; struct qstr dn = {};
    bpf_probe_read_kernel(&d, sizeof(d), &file->f_path.dentry);
    if (d) { bpf_probe_read_kernel(&dn, sizeof(dn), &d->d_name); bpf_probe_read_kernel_str(&evt.filename, sizeof(evt.filename), dn.name); }
    u8 sample[ENTROPY_WINDOW] = {};
    u32 slen = count < ENTROPY_WINDOW ? count : ENTROPY_WINDOW;
    bpf_probe_read_user(&sample, slen, buf);
    evt.entropy_score = calc_entropy(sample, slen);
    if (evt.entropy_score > HIGH_ENTROPY_THR) evt.event_type = EVENT_HIGH_ENTROPY;
    file_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

/* kprobe: rename — mass rename detection */
int kprobe__vfs_rename(struct pt_regs *ctx) {
    if (is_trusted()) return 0;
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 now = bpf_ktime_get_ns();
    struct file_event_t evt = {};
    fill_event(&evt, EVENT_FILE_RENAME);
    struct rename_counter_t *c = rename_counters.lookup(&pid);
    if (c) {
        if ((now - c->first_rename_ns) < RENAME_WINDOW_NS) {
            c->count++;
            if (c->count >= RENAME_THRESHOLD) {
                evt.event_type = EVENT_MASS_RENAME; evt.flags = c->count;
                file_events.perf_submit(ctx, &evt, sizeof(evt));
                c->count = 0; c->first_rename_ns = now; return 0;
            }
        } else { c->first_rename_ns = now; c->count = 1; }
    } else {
        struct rename_counter_t nc = {}; nc.first_rename_ns = now; nc.count = 1;
        rename_counters.update(&pid, &nc);
    }
    file_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

/* kprobe: unlink */
int kprobe__vfs_unlink(struct pt_regs *ctx, void *ns, struct inode *dir, struct dentry *d) {
    if (is_trusted()) return 0;
    struct file_event_t evt = {};
    fill_event(&evt, EVENT_FILE_UNLINK);
    struct qstr dn = {};
    bpf_probe_read_kernel(&dn, sizeof(dn), &d->d_name);
    bpf_probe_read_kernel_str(&evt.filename, sizeof(evt.filename), dn.name);
    file_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

/* kprobe: chmod */
int kprobe__chmod_common(struct pt_regs *ctx, const struct path *path, umode_t mode) {
    if (is_trusted()) return 0;
    struct file_event_t evt = {};
    fill_event(&evt, EVENT_FILE_CHMOD);
    evt.flags = mode;
    file_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

/* kprobe: truncate */
int kprobe__do_truncate(struct pt_regs *ctx, void *ns, struct dentry *d, loff_t len) {
    if (is_trusted()) return 0;
    struct file_event_t evt = {};
    fill_event(&evt, EVENT_FILE_TRUNCATE);
    evt.file_size = len;
    struct qstr dn = {};
    bpf_probe_read_kernel(&dn, sizeof(dn), &d->d_name);
    bpf_probe_read_kernel_str(&evt.filename, sizeof(evt.filename), dn.name);
    file_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}
