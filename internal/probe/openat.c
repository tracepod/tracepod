//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define NAME_MAX      255

/* PROT_EXEC — mmap protection flag passed by userspace.
 * asm-generic/mman-common.h: #define PROT_EXEC 0x4 */
#define PROT_EXEC 0x4

/* Event type discriminator — tells the Go consumer which kprobe fired. */
#define EVENT_OPENAT  1
#define EVENT_EXECVE  2
#define EVENT_MMAP    3
#define EVENT_STAT    4

struct event {
	__u32 type;              /* offset   0 — EVENT_OPENAT / EXECVE / MMAP */
	__u32 pid;               /* offset   4 */
	__u64 cgroup_id;         /* offset   8 */
	__u64 flags_or_prot;     /* offset  16 — openat: open_how.flags; mmap: vm_flags; execve: 0 */
	char  comm[TASK_COMM_LEN];    /* offset  24 */
	char  filename[NAME_MAX + 1]; /* offset  40 — binary path for execve/mmap; opened path for openat */
	char  interp[NAME_MAX + 1];   /* offset 296 — execve: script interpreter path;
	                               * openat/stat with a relative filename: the absolute
	                               * base directory it is relative to (resolve_base);
	                               * else empty */
	/* total: 552 bytes */
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18); /* 256 KB */
} events SEC(".maps");

/* Event-loss counters (schema v3). A per-CPU array so increments are lock-free
 * and loss-proof: each CPU bumps its own slot, userspace sums across CPUs at
 * profile finalisation. Two distinct loss classes are counted here:
 *   STAT_RESERVE_FAILED   — bpf_ringbuf_reserve() returned NULL (ring full): the
 *                           primary buffer-pressure loss point, across all probes.
 *                           A HARD loss — counted toward event_loss.total.
 *   STAT_PATH_READ_FAILED — bpf_probe_read_user_str() faulted on the openat
 *                           filename pointer (e.g. the user page is not yet
 *                           present): the reservation succeeded but the path was
 *                           unreadable, so the open went unidentified. A TOLERATED
 *                           loss — a counted observation lost with a known
 *                           load-independent idle floor (0–2 per container). It is
 *                           reported in event_loss.tolerated, separately gated by
 *                           the consumer, and NEVER folded into total (folding it
 *                           in would put a permanent floor under the strict-zero
 *                           gate on hard losses and defeat it). See
 *                           manifest/eventloss.go and docs/profile-schema/README.md.
 *
 * Both are counted in-kernel — userspace never sees a reservation that never
 * happened, nor a discard the kernel performed. Keep these indices in sync with
 * the Go reader in probe.go (lossStatIndex). */
#define STAT_RESERVE_FAILED       0
#define STAT_PATH_READ_FAILED     1
/* STAT_BASE_RESOLVE_FAILED — a relative openat/stat path whose base directory
 * (the dirfd's directory, or the cwd for AT_FDCWD) could not be resolved
 * in-kernel: the dentry walk was too deep, the base path did not fit, or a
 * kernel read faulted. The event is discarded rather than recorded under a
 * wrong path. Userspace folds it into the same TOLERATED path_read_failed
 * stage: in both cases a file open went unidentified.
 * STAT_BASE_OUTSIDE_ROOT — the base directory is not reachable from the
 * calling task's root (e.g. a dirfd opened before a pivot_root/chroot, as a
 * container runtime's init does). Such a path is not a file of the container
 * filesystem, so it is dropped as a deliberate filter and NOT reported as
 * loss; the slot exists for diagnostics (bpftool map dump). */
#define STAT_BASE_RESOLVE_FAILED  2
#define STAT_BASE_OUTSIDE_ROOT    3
#define STAT_MAX                  4

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, STAT_MAX);
} event_loss_stats SEC(".maps");

/* stat_inc bumps a per-CPU loss counter. The lookup of a fixed key in a
 * preallocated PERCPU_ARRAY cannot fail, so counting is itself loss-proof. */
static __always_inline void stat_inc(__u32 idx)
{
	__u64 *c = bpf_map_lookup_elem(&event_loss_stats, &idx);
	if (c)
		(*c)++;
}

/* ── Relative-path base resolution ────────────────────────────────────────────
 *
 * openat(dirfd, "rel") and openat(AT_FDCWD, "rel") name a file relative to a
 * directory the kernel already holds: the dirfd's open file, or the task's
 * cwd. That directory is resolved HERE, synchronously in the syscall, by
 * walking dentry->d_parent (crossing mounts via struct mount) up to the
 * task's root (fs->root). Stopping at the task's root makes the result
 * container-relative, exactly like the absolute paths the probe captures.
 * Resolving later in userspace from /proc/<pid>/cwd or /proc/<pid>/fd/<n>
 * is racy (the process may have changed directory, closed or reused the fd,
 * exec'd or exited by the time the ring buffer is drained) and recorded
 * wrong paths such as "/5" or "/APKINDEX.tar.gz".
 *
 * bpf_d_path() is not used: it is not allowed in kprobe programs. The walk is
 * lockless (like every BPF path walker); a concurrent rename of an ancestor
 * directory can yield a torn path for that one event.
 *
 * The base is written as a forward absolute path ("/", "/usr/share/nginx")
 * into event.interp (always empty for openat/stat otherwise). Userspace joins
 * it with the user-supplied relative string. The relative part stays as the
 * caller named it (symlinks in it unresolved); the base is the directory's
 * canonical path, as /proc/<pid>/cwd would show it. */
#define AT_FDCWD          (-100)
#define RESOLVE_IN_ROOT   0x10   /* openat2: absolute paths are dirfd-relative */
#define BASE_MAX_DEPTH    32     /* path components in a base directory */
#define BASE_MAX_STEPS    64     /* components + mount crossings */
#define BASE_BUF          256    /* == sizeof(event.interp) */

#define BASE_OK            0
#define BASE_FAILED        1     /* unresolvable: count + drop */
#define BASE_OUTSIDE_ROOT  2     /* not under the task's root: drop */
#define BASE_NO_FD         3     /* dirfd not open: the syscall fails EBADF */

struct base_scratch {
	__u64 names[BASE_MAX_DEPTH]; /* const unsigned char * (bpf2go cannot emit pointer types) */
	char buf[BASE_BUF * 2]; /* slack so a NAME_MAX read at any offset < BASE_BUF stays in bounds */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct base_scratch);
	__uint(max_entries, 1);
} base_scratch SEC(".maps");

static __always_inline struct vfsmount *mount_to_vfsmount(struct mount *m)
{
	return (struct vfsmount *)((void *)m + bpf_core_field_offset(struct mount, mnt));
}

static __always_inline struct mount *vfsmount_to_mount(struct vfsmount *v)
{
	return (struct mount *)((void *)v - bpf_core_field_offset(struct mount, mnt));
}

/* The two walks below run under bpf_loop() (kernel >= 5.17; every kernel the
 * sensor is tested on is 6.1 or newer) rather than as plain bounded loops: the verifier checks a
 * bpf_loop callback once instead of once per iteration and per branch, and the
 * plain-loop version exceeded the 1M processed-instruction limit. */
#define BASE_RUNNING (-1)

struct walk_ctx {
	struct dentry   *dentry;
	struct vfsmount *vfsmnt;
	struct mount    *mnt;
	struct dentry   *root_dentry;
	struct vfsmount *root_mnt;
	__u32 n;      /* components collected into base_scratch.names */
	int   status; /* BASE_RUNNING until the walk ends */
};

/* walk_step: one step of the leaf → root walk (pass 1). */
static long walk_step(__u32 i, void *data)
{
	struct walk_ctx *c = data;
	/* Copy to locals: a walk_ctx field used inside BPF_CORE_READ() would
	 * itself be treated as a CO-RE access against the local struct. */
	struct dentry *dentry = c->dentry;
	struct vfsmount *vfsmnt = c->vfsmnt;
	struct mount *mnt = c->mnt;
	__u32 zero = 0;
	struct base_scratch *s = bpf_map_lookup_elem(&base_scratch, &zero);
	if (!s) {
		c->status = BASE_FAILED;
		return 1;
	}
	if (dentry == c->root_dentry && vfsmnt == c->root_mnt) {
		c->status = BASE_OK;
		return 1;
	}
	struct dentry *mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
	if (dentry == mnt_root) {
		/* Top of this mount: continue from its mountpoint in the parent. */
		struct mount *parent = BPF_CORE_READ(mnt, mnt_parent);
		if (!parent || parent == mnt) {
			/* Namespace top without passing the task's root. */
			c->status = BASE_OUTSIDE_ROOT;
			return 1;
		}
		c->dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
		c->mnt = parent;
		c->vfsmnt = mount_to_vfsmount(parent);
		return 0;
	}
	struct dentry *up = BPF_CORE_READ(dentry, d_parent);
	if (!up || up == dentry) {
		/* A filesystem root that is not a mount root: disconnected. */
		c->status = BASE_OUTSIDE_ROOT;
		return 1;
	}
	if (c->n >= BASE_MAX_DEPTH) {
		c->status = BASE_FAILED; /* too deep */
		return 1;
	}
	s->names[c->n & (BASE_MAX_DEPTH - 1)] = (__u64)BPF_CORE_READ(dentry, d_name.name);
	c->n++;
	c->dentry = up;
	return 0;
}

struct emit_ctx {
	__u32 n;
	__u32 off;    /* index of the terminating NUL written so far */
	int   status;
};

/* emit_step: append component (n - 1 - j) as "/name" (pass 2, root → leaf). */
static long emit_step(__u32 j, void *data)
{
	struct emit_ctx *c = data;
	if (j >= c->n) {
		c->status = BASE_OK;
		return 1;
	}
	__u32 zero = 0;
	struct base_scratch *s = bpf_map_lookup_elem(&base_scratch, &zero);
	if (!s) {
		c->status = BASE_FAILED;
		return 1;
	}
	__u32 off = c->off;
	if (off >= BASE_BUF - 1) {
		c->status = BASE_FAILED; /* base path longer than BASE_BUF - 1 */
		return 1;
	}
	/* The masks keep every write provably inside buf (BASE_BUF * 2 bytes,
	 * so a NAME_MAX + 1 read at any masked offset fits). The empty asm stops
	 * clang from dropping a mask it can prove redundant: the verifier cannot. */
	__u32 slash = off, pos = off + 1, idx = c->n - 1 - j;
	asm volatile("" : "+r"(slash), "+r"(pos), "+r"(idx));
	s->buf[slash & (BASE_BUF - 1)] = '/';
	const unsigned char *name = (const unsigned char *)s->names[idx & (BASE_MAX_DEPTH - 1)];
	long r = bpf_probe_read_kernel_str(&s->buf[pos & (BASE_BUF - 1)], NAME_MAX + 1, name);
	if (r <= 1) {
		c->status = BASE_FAILED; /* fault, or an empty component */
		return 1;
	}
	off += r; /* now indexes the NUL just written */
	if (off > BASE_BUF - 1) {
		c->status = BASE_FAILED;
		return 1;
	}
	c->off = off;
	return 0;
}

/* resolve_into_scratch writes the absolute, task-root-relative path of the
 * file dfd refers to (usually a directory; the cwd for AT_FDCWD) into
 * base_scratch.buf, NUL-terminated, and its length into *len. Returns BASE_*. */
static __always_inline int resolve_into_scratch(int dfd, __u32 *len)
{
	__u32 zero = 0;
	struct base_scratch *s;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct fs_struct *fs = BPF_CORE_READ(task, fs);
	if (!fs)
		return BASE_FAILED;

	struct walk_ctx w = {};
	w.root_dentry = BPF_CORE_READ(fs, root.dentry);
	w.root_mnt = BPF_CORE_READ(fs, root.mnt);
	if (dfd == AT_FDCWD) {
		w.dentry = BPF_CORE_READ(fs, pwd.dentry);
		w.vfsmnt = BPF_CORE_READ(fs, pwd.mnt);
	} else {
		if (dfd < 0)
			return BASE_NO_FD;
		struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
		if (!fdt)
			return BASE_FAILED;
		unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
		if ((unsigned int)dfd >= max_fds)
			return BASE_NO_FD;
		struct file **fds = BPF_CORE_READ(fdt, fd);
		struct file *f = NULL;
		if (bpf_probe_read_kernel(&f, sizeof(f), &fds[dfd]) != 0)
			return BASE_FAILED;
		if (!f)
			return BASE_NO_FD;
		w.dentry = BPF_CORE_READ(f, f_path.dentry);
		w.vfsmnt = BPF_CORE_READ(f, f_path.mnt);
	}
	if (!w.dentry || !w.vfsmnt)
		return BASE_FAILED;
	w.mnt = vfsmount_to_mount(w.vfsmnt);
	w.status = BASE_RUNNING;

	/* Pass 1: walk leaf → root, remembering each component's name. */
	bpf_loop(BASE_MAX_STEPS, walk_step, &w, 0);
	if (w.status != BASE_OK)
		return w.status == BASE_RUNNING ? BASE_FAILED : w.status;

	if (w.n == 0) {
		s = bpf_map_lookup_elem(&base_scratch, &zero);
		if (!s)
			return BASE_FAILED;
		s->buf[0] = '/';
		s->buf[1] = 0;
		*len = 1;
		return BASE_OK;
	}

	/* Pass 2: write the components root → leaf as "/a/b/c". */
	struct emit_ctx em = { .n = w.n, .off = 0, .status = BASE_RUNNING };
	bpf_loop(BASE_MAX_DEPTH + 1, emit_step, &em, 0);
	if (em.status != BASE_OK)
		return BASE_FAILED;
	*len = em.off;
	return BASE_OK;
}

/* resolve_join resolves dfd like resolve_into_scratch and, when rest (a
 * KERNEL string) is non-NULL, appends "/" + rest. The result is copied into
 * out[BASE_BUF]. ".." and "." in rest are left for userspace to clean. */
static __always_inline int resolve_join(int dfd, const char *rest, char *out)
{
	__u32 len = 0;
	int st = resolve_into_scratch(dfd, &len);
	if (st != BASE_OK)
		return st;
	__u32 zero = 0;
	struct base_scratch *s = bpf_map_lookup_elem(&base_scratch, &zero);
	if (!s)
		return BASE_FAILED;
	if (rest) {
		if (len >= BASE_BUF - 1)
			return BASE_FAILED;
		/* Base "/" already ends in a slash: append rest right after it. */
		__u32 slash = len, pos = len == 1 ? 1 : len + 1;
		asm volatile("" : "+r"(slash), "+r"(pos));
		if (len != 1)
			s->buf[slash & (BASE_BUF - 1)] = '/';
		long r = bpf_probe_read_kernel_str(&s->buf[pos & (BASE_BUF - 1)], NAME_MAX + 1, rest);
		if (r <= 1)
			return BASE_FAILED;
		if (pos + r - 1 > BASE_BUF - 1)
			return BASE_FAILED; /* joined path longer than BASE_BUF - 1 */
	}
	if (bpf_probe_read_kernel(out, BASE_BUF, s->buf) != 0)
		return BASE_FAILED;
	out[BASE_BUF - 1] = 0;
	return BASE_OK;
}

/* resolve_base writes the absolute, task-root-relative path of dfd's
 * directory (or the cwd for AT_FDCWD) into out[BASE_BUF]. Returns BASE_*. */
static __always_inline int resolve_base(int dfd, char *out)
{
	return resolve_join(dfd, NULL, out);
}

/* base_action maps a BASE_* status to 0 (submit) or -1 (discard), counting
 * the discards that are a lost observation. */
static __always_inline int base_action(int st)
{
	switch (st) {
	case BASE_OK:
		return 0;
	case BASE_OUTSIDE_ROOT:
		stat_inc(STAT_BASE_OUTSIDE_ROOT);
		return -1;
	case BASE_NO_FD:
		return -1; /* the syscall itself fails with EBADF: nothing was opened */
	default:
		stat_inc(STAT_BASE_RESOLVE_FAILED);
		return -1;
	}
}

/* attach_base fills e->interp with the base directory when e->filename is
 * relative (or always, for openat2 RESOLVE_IN_ROOT). Returns 0 to submit the
 * event, -1 if it must be discarded (already counted where it is a loss). */
static __always_inline int attach_base(struct event *e, int dfd, int in_root)
{
	e->interp[0] = 0;
	if (e->filename[0] == 0)
		return 0; /* AT_EMPTY_PATH: no path to record; userspace skips it */
	if (e->filename[0] == '/' && !in_root)
		return 0;
	return base_action(resolve_base(dfd, e->interp));
}

/* parse_dev_fd recognises "/dev/fd/<N>" and "/dev/fd/<N>/<rest>" in p (an
 * event field). That is the name the kernel gives an execveat(dirfd, "rest")
 * (or execveat(fd, "", AT_EMPTY_PATH)) in bprm->filename. Sets *fd and
 * *rest_off (-1 when there is no rest). Returns 1 on a match. */
static __always_inline int parse_dev_fd(const char *p, int *fd, int *rest_off)
{
	if (p[0] != '/' || p[1] != 'd' || p[2] != 'e' || p[3] != 'v' ||
	    p[4] != '/' || p[5] != 'f' || p[6] != 'd' || p[7] != '/')
		return 0;
	int v = 0;
	int i;
#pragma unroll
	for (i = 8; i < 8 + 9; i++) { /* <= 9 digits: no int overflow */
		char c = p[i];
		if (c < '0' || c > '9')
			break;
		v = v * 10 + (c - '0');
	}
	if (i == 8)
		return 0;
	if (p[i] == 0)
		*rest_off = -1;
	else if (p[i] == '/')
		*rest_off = i + 1;
	else
		return 0;
	*fd = v;
	return 1;
}

/* resolve_exec_path rewrites dst — an event field holding a copy of the
 * kernel string src (bprm->filename or bprm->interp) — into an absolute,
 * container-relative path when it is relative (execve("./run"): relative to
 * the cwd) or a "/dev/fd/N[/rest]" execveat name (relative to fd N, which is
 * still open at security_bprm_check). Other absolute paths are kept as named.
 * Returns 0 to submit, -1 to discard (counted where it is a loss). */
static __always_inline int resolve_exec_path(char *dst, const char *src)
{
	if (dst[0] == 0)
		return 0;
	if (dst[0] != '/')
		return base_action(resolve_join(AT_FDCWD, src, dst));
	int fd = 0, rest_off = -1;
	if (!parse_dev_fd(dst, &fd, &rest_off))
		return 0;
	const char *rest = rest_off < 0 ? NULL : src + rest_off;
	return base_action(resolve_join(fd, rest, dst));
}

/* Userspace populates this map with the cgroup IDs of containers being
 * profiled. The kprobe discards events for any cgroup not in this map.
 * Key: cgroup ID (u64). Value: u8 sentinel (always 1). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, __u8);
	__uint(max_entries, 1024);
} allowed_cgroups SEC(".maps");

/* kprobe/do_sys_openat2 fires at the kernel's unified open handler, called
 * for both openat(2) and openat2(2). The raw user-space filename string is
 * captured as provided by the caller — absolute paths ("/usr/lib/libc.so")
 * are emitted directly. For relative paths ("app.rb", "self/setgroups") the
 * directory they are relative to — the dirfd's directory, or the cwd for
 * AT_FDCWD — is resolved in-kernel at this point (resolve_base) and carried
 * in event.interp; userspace joins the two. An open whose base cannot be
 * resolved is discarded and counted, never recorded under a guessed path.
 *
 * We do not use bpf_d_path here: it is not allowed in kprobe programs. An
 * absolute path is recorded as the caller named it (symlinks unresolved),
 * which is what the manifest records. */
SEC("kprobe/do_sys_openat2")
int BPF_KPROBE(kprobe_openat, int dfd, const char *filename,
               struct open_how *how)
{
	/* Filter early: only emit events for cgroups the userspace plugin has
	 * allowed.  Kernel threads and host processes are in the root cgroup
	 * and will not be in allowed_cgroups. */
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u8 *allowed = bpf_map_lookup_elem(&allowed_cgroups, &cgroup_id);
	if (!allowed)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAILED);
		return 0;
	}

	e->type = EVENT_OPENAT;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->cgroup_id = cgroup_id;
	/* Read open flags from the kernel-space open_how struct.
	 * The access mode bits (O_RDONLY/O_WRONLY/O_RDWR) and O_APPEND have the
	 * same values as the user-space open(2) flags. */
	e->flags_or_prot = BPF_CORE_READ(how, flags);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	long n = bpf_probe_read_user_str(e->filename, sizeof(e->filename), filename);
	if (n <= 0) {
		/* Filename pointer unreadable (e.g. page not yet present). The reservation
		 * succeeded but the path could not be read, so the open goes unidentified
		 * — a lost observation. This is a path-read fault, a different class from a
		 * capacity/transport drop: it has a known load-independent idle floor, so
		 * it is counted as a TOLERATED loss (event_loss.tolerated.path_read_failed)
		 * and never folded into total. See the STAT_* note above. */
		stat_inc(STAT_PATH_READ_FAILED);
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	/* Relative path (or openat2 RESOLVE_IN_ROOT): resolve the directory it
	 * is relative to now, while the dirfd and cwd are still the ones the
	 * kernel uses for this open. See resolve_base. */
	__u64 resolve = BPF_CORE_READ(how, resolve);
	if (attach_base(e, dfd, (resolve & RESOLVE_IN_ROOT) != 0) != 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* kprobe/vfs_fstatat — the kernel's unified fstatat handler, reached by the
 * stat/lstat/fstatat/newfstatat family (glibc and musl stat() both land here
 * on modern kernels). The filename argument is the raw USER-space pointer —
 * vfs_fstatat performs getname() internally — so the capture mirrors the
 * openat probe exactly, including the tolerated path-read-fault accounting.
 *
 * Why trace stats at all: interpreters prove files are required without ever
 * opening them. CPython stats a module's .py source and then loads only the
 * cached pyc; an image built from open observations alone cannot boot. The
 * probe is attached only when the sensor runs with --trace-stat (see
 * probe.Options.TraceStat) — stat volume is much higher than open volume, and
 * the schema-v3 event-loss counters make any resulting ring-buffer pressure
 * visible rather than silent.
 *
 * statx(2) does NOT pass through vfs_fstatat on all kernel versions; it is a
 * documented follow-up (KNOWN-LIMITATIONS §6). */
SEC("kprobe/vfs_fstatat")
int BPF_KPROBE(kprobe_stat, int dfd, const char *filename)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u8 *allowed = bpf_map_lookup_elem(&allowed_cgroups, &cgroup_id);
	if (!allowed)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAILED);
		return 0;
	}

	e->type = EVENT_STAT;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->cgroup_id = cgroup_id;
	e->flags_or_prot = 0;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	long n = bpf_probe_read_user_str(e->filename, sizeof(e->filename), filename);
	if (n <= 0) {
		stat_inc(STAT_PATH_READ_FAILED);
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	if (attach_base(e, dfd, 0) != 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* security_bprm_check — called after prepare_binprm() has fully populated
 * linux_binprm. At this point bprm->filename is the binary path and
 * bprm->interp is the script interpreter (e.g. /usr/bin/python3 for a
 * #!/usr/bin/python3 script). For native ELF binaries interp == filename.
 *
 * We use this hook instead of do_execveat_common because bprm is not yet
 * allocated at do_execveat_common entry, making field access unsafe there.
 *
 * bprm->filename is the name as passed: "./run" for a relative execve, and
 * "/dev/fd/<dirfd>/run" for execveat(dirfd, "run"). resolve_exec_path turns
 * both into the absolute container path (see resolve_base). */
SEC("kprobe/security_bprm_check")
int BPF_KPROBE(kprobe_execve, struct linux_binprm *bprm)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u8 *allowed = bpf_map_lookup_elem(&allowed_cgroups, &cgroup_id);
	if (!allowed)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAILED);
		return 0;
	}

	e->type = EVENT_EXECVE;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->cgroup_id = cgroup_id;
	e->flags_or_prot = 0;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	/* bprm->filename: the binary being exec'd */
	const char *fname = BPF_CORE_READ(bprm, filename);
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), fname);

	/* bprm->interp: the interpreter (equals filename for ELF binaries) */
	const char *interp = BPF_CORE_READ(bprm, interp);
	bpf_probe_read_kernel_str(e->interp, sizeof(e->interp), interp);

	/* Relative ("./run", resolved against the cwd) and execveat
	 * ("/dev/fd/N/run", resolved against fd N) names become the absolute
	 * container path now, while the cwd and fd are still the ones the
	 * kernel used. Both fields, so interp == filename still holds for an
	 * ELF binary and a relative shebang interpreter resolves too. */
	if (resolve_exec_path(e->filename, fname) != 0 ||
	    resolve_exec_path(e->interp, interp) != 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* security_mmap_file — LSM hook called on every file-backed mmap(2) before
 * the mapping is created. Filters on PROT_EXEC and drops anonymous mappings.
 *
 * Path note: kprobe programs cannot use bpf_d_path() (requires LSM or iter
 * program type). We read the filename component only (d_name.name), which
 * gives the basename such as "libc.so.6". The Go handler correlates this
 * basename against paths already recorded by the openat probe — every file
 * mmap'd PROT_EXEC was opened via openat first by the dynamic linker, so
 * the full path is guaranteed to exist in the manifest before the mmap fires.
 * The handler merges the AccessMmap mode into the matching entry by suffix. */
SEC("kprobe/security_mmap_file")
int BPF_KPROBE(kprobe_mmap, struct file *file, unsigned long prot,
               unsigned long flags)
{
	if (!file)
		return 0;
	if (!(prot & PROT_EXEC))
		return 0;

	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u8 *allowed = bpf_map_lookup_elem(&allowed_cgroups, &cgroup_id);
	if (!allowed)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAILED);
		return 0;
	}

	e->type = EVENT_MMAP;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->cgroup_id = cgroup_id;
	e->flags_or_prot = prot;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	/* Read the filename component from the dentry. This is the basename only
	 * (e.g. "libc.so.6"), not the full path — see path note above. */
	const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), name);
	e->interp[0] = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
