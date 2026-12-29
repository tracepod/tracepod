# Architecture

## Overview

Tracepod has three components that form a pipeline:

```
┌──────────────────────────────────────────────────────────────┐
│  Kubernetes node                                              │
│                                                              │
│  ┌──────────────┐  eBPF kprobes    ┌──────────────────────┐ │
│  │  Container   │─(openat/execve/─►│   eBPF sensor        │ │
│  │  (nginx etc) │   mmap)          │   (DaemonSet pod)    │ │
│  └──────────────┘                  └──────────┬───────────┘ │
│                                               │              │
│                                      file manifest (JSON)    │
└──────────────────────────────────────────────┼───────────────┘
                                               │
                                               ▼
                                     ┌──────────────────┐
                                     │   harden CLI     │
                                     │                  │
                                     │  1. Pull source  │
                                     │  2. Resolve ELF  │
                                     │  3. Build layer  │
                                     │  4. Write OCI    │
                                     └──────────────────┘
```

## eBPF sensor

The sensor attaches three kprobes using [cilium/ebpf](https://github.com/cilium/ebpf)
with CO-RE (Compile Once, Run Everywhere) BPF objects. Events flow through a ring buffer
to the userspace consumer.

Each event is filtered by cgroup namespace inode — only events from the target container
reach userspace. The sensor uses the containerd NRI (`StopContainer` hook) to learn when a
container stops and submit the complete manifest.

containerd bounds every NRI hook by its plugin request timeout (2s by default) and drops
the plugin connection when a hook overruns it. The `StopContainer` hook therefore only
takes the final snapshot of the container's in-memory profile and queues it; a pool of 8
workers writes the manifest file and POSTs it to `--controller-url` in the background.
The queue holds up to 1024 profiles; when it is full the profile is dropped with a
warning in the sensor log. A container's final POST is always sent after any interim
snapshot POST for it. On `SIGTERM`/`SIGINT` the sensor flushes every running container
and waits up to 20s for the queue to drain, then logs how many deliveries were lost, if
any.

If containerd closes the NRI connection anyway, the sensor logs an error, flushes the
same way and exits with status 1, so the restart is visible. It does not reconnect in
process: a new registration would replay `Synchronize` and adopt every running
container a second time.

The three kprobes are:

- **`kprobe/do_sys_openat2`** — fires on every file open. The raw user-space path string is
  captured. Absolute paths are passed through directly; for relative paths (e.g. `app.rb`
  opened via `openat(AT_FDCWD, ...)`, or `ca-certificates.list` via `openat(dirfd, ...)`)
  the directory they are relative to is resolved in the kernel (see below).
- **`kprobe/security_bprm_check`** — fires after `prepare_binprm()` has fully populated
  `linux_binprm`. Captures both the binary path and the shebang interpreter path (e.g.
  `/usr/bin/python3` for a `#!/usr/bin/python3` script). For native ELF binaries, both
  fields are identical.
- **`kprobe/security_mmap_file`** — fires on every file-backed `mmap(2)` with `PROT_EXEC`.
  Captures the basename only (e.g. `libc.so.6`) because `bpf_d_path` is unavailable in
  kprobe context. The userspace handler correlates the basename against full paths already
  recorded by the openat probe — the dynamic linker always opens a file before mapping it.

### Relative path resolution

Relative paths are resolved **in the kernel, at syscall time**. When the
filename an `openat`/`openat2`/`fstatat` call passes is relative (or `openat2` uses
`RESOLVE_IN_ROOT`), the probe resolves the directory it is relative to — the dirfd's
open file, or the task's cwd for `AT_FDCWD` — by walking `dentry->d_parent` and crossing
mounts through `struct mount` up to the task's root (`fs->root`), with CO-RE reads under
`bpf_loop()` (`resolve_base` in `internal/probe/openat.c`). Stopping at the task's root
makes the result container-relative, like the absolute paths the probe captures. The base
directory travels in the event's `interp` field (otherwise unused for opens and stats) and
userspace joins it with the relative string (`ringbuf.JoinBase`). The relative part is kept
as the caller named it (symlinks in it unresolved); the base is the directory's canonical
path, as `/proc/<pid>/cwd` shows it (e.g. `chdir("/bin")` on a merged-/usr image gives
`/usr/bin`).

The execve probe (`security_bprm_check`) uses the same resolver for `bprm->filename` and
`bprm->interp`: a relative name (`./run`) is joined with the cwd, and the
`/dev/fd/<N>/<name>` name the kernel gives `execveat(dirfd, name)` (or `/dev/fd/<N>` with
`AT_EMPTY_PATH`) is resolved against fd N, which is still open at that point. The joined
path is written back into the event, so userspace records it like any absolute exec.

Limits: a base directory longer than 255 bytes or deeper than 32 components, or a kernel
read fault during the walk, drops the event and counts it in the tolerated
`path_read_failed` stage. A base outside the task's root (a dirfd opened before a
`pivot_root`/`chroot`, as a runtime's init process holds) is not a container path and is
dropped without being counted as loss. The walk is lockless: a concurrent rename of an
ancestor directory can produce a torn path for that one event.

Earlier versions resolved relative paths in userspace from `/proc/<pid>/cwd` when the event
was consumed. That ignored the dirfd entirely and raced with the process (it may have
changed directory or exited), recording wrong paths such as `/5`, `/self/setgroups` or
`/APKINDEX.*.tar.gz`.

## Manifest

The manifest is the core data structure:

```json
{
  "files": {
    "/usr/sbin/nginx": {
      "source":          "direct",
      "first_seen":      "2026-01-01T00:00:00Z",
      "last_seen":       "2026-01-01T01:00:00Z",
      "count":           42
    },
    "/lib/libssl.so.3": {
      "source":          "inferred-elf",
      ...
    }
  }
}
```

Each file carries an `observation_source` that records how it was discovered:

| Source | Meaning |
|--------|---------|
| `direct` | Observed by eBPF kprobe |
| `inferred-elf` | ELF shared library dependency resolved from a `direct` binary |
| `inferred-runtime` | Language-runtime companion rule (e.g. a CPython `__pycache__` pyc implies its sibling `.py` source, which the interpreter stats but never opens; CPython's `getpath` landmarks `lib/python3.N/os.py` and `lib-dynload`) |
| `directory-inclusion` | Safe-mode directory expansion |
| `manual` | Added explicitly via `--include` flag |

This distinction is what makes confidence scoring and audit trails possible.

## Hardener

The hardener (`hardener/builder.go`) takes a manifest and a source OCI image and
produces a new minimal image:

1. **Pull** the source image via `google/go-containerregistry`
2. **Resolve ELF dependencies** — walk each `direct` binary's shared library requirements
   recursively via `readelf` + `ld.so.conf` parsing
3. **Build a single deterministic layer** — sorted paths, mode, owner, mtime and xattrs from the source layer headers, scratch base
4. **Preserve the original config** — `Entrypoint`, `Cmd`, `Env`, `User`, `WorkingDir`,
   `ExposedPorts`, `Healthcheck`; add `com.tracepod.*` provenance labels
5. **Write OCI layout** to disk; optionally push via crane

## ELF dependency resolver

The ELF resolver (`hardener/elf.go`) is the #1 correctness risk in the pipeline.
It must handle `RPATH`, `RUNPATH`, `LD_LIBRARY_PATH`, `/etc/ld.so.conf.d/` includes, and
`dlopen()` patterns. Missing a dependency causes the hardened image to crash at runtime.

## Confidence scoring

Each manifest gets a confidence score (0–100) based on:

- Profiling window length
- Ratio of `direct` to `inferred-elf` observations
- Presence of cold-start paths
- Number of distinct observation events

See `manifest/confidence.go` for the scoring model.
