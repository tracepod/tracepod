//go:build linux

package main

import (
	"testing"

	"github.com/tracepod/tracepod/internal/ringbuf"
	"github.com/tracepod/tracepod/manifest"
)

func relpathEvent(typ uint32, cg uint64, filename, base string) ringbuf.Event {
	var e ringbuf.Event
	e.Type = typ
	e.Pid = 42
	e.CgroupID = cg
	copy(e.Comm[:], "test")
	copy(e.Filename[:], filename)
	copy(e.Interp[:], base)
	return e
}

// A relative openat/stat path is recorded under the base directory the kernel
// resolved for it, never under "/" + the relative string; one that arrives
// without a base is dropped and counted, not guessed.
func TestHandleOpenat_RelativePathUsesKernelBase(t *testing.T) {
	const cg = 777
	r := &cgroupRouter{
		aggs:     map[uint64]*manifest.Aggregator{cg: manifest.NewAggregator("ctr-relpath", "")},
		denyList: manifest.DefaultDenyList(),
	}

	r.handle(relpathEvent(ringbuf.EventTypeOpenat, cg, "ca-certificates.list", "/etc/apk/protected_paths.d"))
	r.handle(relpathEvent(ringbuf.EventTypeOpenat, cg, "APKINDEX.1.tar.gz", "/var/cache/apk"))
	r.handle(relpathEvent(ringbuf.EventTypeOpenat, cg, "../conf/app.yml", "/srv/app/bin"))
	r.handle(relpathEvent(ringbuf.EventTypeOpenat, cg, "/etc/passwd", ""))
	r.handle(relpathEvent(ringbuf.EventTypeStat, cg, "os.py", "/usr/lib/python3.12"))
	// dirfd on /proc: resolves into a denylisted path and is dropped as noise
	// (it is NOT recorded as "/self/setgroups").
	r.handle(relpathEvent(ringbuf.EventTypeOpenat, cg, "self/setgroups", "/proc"))
	// No base for a relative path: dropped and counted.
	r.handle(relpathEvent(ringbuf.EventTypeOpenat, cg, "11", ""))
	r.handle(relpathEvent(ringbuf.EventTypeStat, cg, "x.py", ""))

	files := r.aggs[cg].Snapshot().Files
	for _, want := range []string{
		"/etc/apk/protected_paths.d/ca-certificates.list",
		"/var/cache/apk/APKINDEX.1.tar.gz",
		"/srv/app/conf/app.yml",
		"/etc/passwd",
		"/usr/lib/python3.12/os.py",
	} {
		if _, ok := files[want]; !ok {
			t.Errorf("manifest missing %s", want)
		}
	}
	for _, bogus := range []string{
		"/ca-certificates.list", "/APKINDEX.1.tar.gz", "/self/setgroups",
		"/proc/self/setgroups", "/11", "/x.py", "/os.py",
	} {
		if _, ok := files[bogus]; ok {
			t.Errorf("manifest has bogus entry %s", bogus)
		}
	}
	if len(files) != 5 {
		t.Errorf("manifest has %d entries, want 5: %v", len(files), files)
	}
	if got := r.baseUnresolved.Load(); got != 2 {
		t.Errorf("baseUnresolved = %d, want 2", got)
	}
}

// The execve probe resolves "./run" (cwd) and "/dev/fd/N/run" (execveat) to
// absolute paths in-kernel; userspace cleans them ("." / ".."), records the
// interpreter separately only when it differs, and still drops anything left
// relative or under /dev/fd.
func TestHandleExecve_KernelResolvedPaths(t *testing.T) {
	const cg = 778
	r := &cgroupRouter{
		aggs:     map[uint64]*manifest.Aggregator{cg: manifest.NewAggregator("ctr-exec", "")},
		denyList: manifest.DefaultDenyList(),
	}

	// execve("./run") from /app: the kernel joins the cwd with "./run".
	r.handle(relpathEvent(ringbuf.EventTypeExecve, cg, "/app/./run", "/app/./run"))
	// execve("../tools/x") from /app/bin.
	r.handle(relpathEvent(ringbuf.EventTypeExecve, cg, "/app/bin/../tools/x", "/app/bin/../tools/x"))
	// Script run by relative path: interp from the shebang differs.
	r.handle(relpathEvent(ringbuf.EventTypeExecve, cg, "/app/./start.sh", "/bin/sh"))
	// Unresolved forms never reach the manifest.
	r.handle(relpathEvent(ringbuf.EventTypeExecve, cg, "./unresolved", "./unresolved"))
	r.handle(relpathEvent(ringbuf.EventTypeExecve, cg, "/dev/fd/3/run", "/dev/fd/3/run"))

	files := r.aggs[cg].Snapshot().Files
	for _, want := range []string{"/app/run", "/app/tools/x", "/app/start.sh", "/bin/sh"} {
		e, ok := files[want]
		if !ok {
			t.Errorf("manifest missing %s", want)
			continue
		}
		found := false
		for _, m := range e.AccessModes {
			if m == manifest.AccessExecute {
				found = true
			}
		}
		if !found {
			t.Errorf("%s recorded without the execute mode: %v", want, e.AccessModes)
		}
	}
	if len(files) != 4 {
		t.Errorf("manifest has %d entries, want 4: %v", len(files), files)
	}
}
