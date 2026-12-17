// Package ringbuf decodes events from the BPF ring buffer.
package ringbuf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"sync/atomic"

	ebpfringbuf "github.com/cilium/ebpf/ringbuf"
)

// Event type constants — mirror the EVENT_* defines in openat.c.
const (
	EventTypeOpenat uint32 = 1
	EventTypeExecve uint32 = 2
	EventTypeMmap   uint32 = 3
	EventTypeStat   uint32 = 4 // vfs_fstatat existence check (--trace-stat)
)

// Event mirrors the BPF event struct in openat.c. Field sizes and order must
// match exactly — binary.Read deserialises raw kernel memory into this struct.
// Layout (552 bytes):
//
//	type(4) pid(4) cgroup_id(8) flags_or_prot(8) comm(16) filename(256) interp(256)
//
// NOTE: requires ./dev.sh generate after editing openat.c to recompile the BPF
// program. The generated openat_bpfel.go / openat_bpfeb.go embed the compiled
// bytecode; this struct is maintained manually to mirror the C layout.
type Event struct {
	Type        uint32 // EVENT_OPENAT / EVENT_EXECVE / EVENT_MMAP
	Pid         uint32
	CgroupID    uint64
	FlagsOrProt uint64 // openat: open_how.flags; mmap: vm_flags; execve: 0
	Comm        [16]byte
	Filename    [256]byte
	Interp      [256]byte // execve: script interpreter path; openat/stat: base directory of a relative path (BasePath); else empty
}

// Path returns the null-terminated filename from the event.
func (e Event) Path() string { return nullTerminated(e.Filename[:]) }

// Process returns the null-terminated comm (process name) from the event.
func (e Event) Process() string { return nullTerminated(e.Comm[:]) }

// InterpPath returns the null-terminated interpreter path from an execve event.
// For native ELF binaries this equals Path(). Empty for non-execve events.
func (e Event) InterpPath() string { return nullTerminated(e.Interp[:]) }

// BasePath returns, for an openat or stat event whose Path() is relative, the
// absolute directory the path is relative to (the dirfd's directory, or the
// cwd for AT_FDCWD), resolved in-kernel at syscall time relative to the
// task's root — so it is container-relative. The kernel carries it in the
// Interp field, which is otherwise empty for these events. Empty for absolute
// paths, and for execve/mmap events (where Interp means something else).
func (e Event) BasePath() string {
	if e.Type != EventTypeOpenat && e.Type != EventTypeStat {
		return ""
	}
	return nullTerminated(e.Interp[:])
}

// ResolvedPath returns the absolute, container-relative path an openat or
// stat event names: Path() itself when it is absolute, else Path() joined with
// BasePath(). ok is false when the path is empty, or relative without a base
// directory (the kernel program discards those itself, so this is defensive).
// See JoinBase.
func (e Event) ResolvedPath() (string, bool) {
	return JoinBase(e.BasePath(), e.Path())
}

// JoinBase joins a raw openat/stat path with the base directory the kernel
// resolved for it. base is "" for an absolute raw path; otherwise it is the
// absolute directory of the dirfd (or the cwd for AT_FDCWD). For openat2
// with RESOLVE_IN_ROOT the base is set even for an absolute raw path, which
// is then relative to it. Returns ok=false for an empty raw path or a relative
// raw path without an absolute base. The result is lexically cleaned (".."
// never climbs above "/"); an absolute raw path without a base is returned
// unchanged, for the caller's own cleaning.
func JoinBase(base, raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if base == "" {
		if raw[0] != '/' {
			return "", false
		}
		return raw, true
	}
	if base[0] != '/' {
		return "", false
	}
	return path.Join(base, raw), true
}

// Reader is satisfied by *ebpf/ringbuf.Reader. Declared as an interface so
// tests can inject a mock without a running kernel.
type Reader interface {
	Read() (ebpfringbuf.Record, error)
	Close() error
}

// Consumer reads raw records from a BPF ring buffer and dispatches structured events.
type Consumer struct {
	rd      Reader
	handler func(Event)

	// decodeFailures counts committed records too short/malformed to decode into
	// an Event — the decode_failed event-loss stage (schema v3). Atomic so the
	// sensor's loss reader can read it from another goroutine while Run writes.
	decodeFailures atomic.Uint64
}

// New returns a Consumer. handler is called once per successfully decoded event.
// Malformed records (too short to decode) are silently skipped.
func New(rd Reader, handler func(Event)) *Consumer {
	return &Consumer{rd: rd, handler: handler}
}

// Run blocks, reading events until the reader is closed. It returns nil on a
// clean close and a non-nil error only for unrecoverable reader failures.
func (c *Consumer) Run() error {
	for {
		rec, err := c.rd.Read()
		if err != nil {
			if errors.Is(err, ebpfringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}

		var e Event
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &e); err != nil {
			// Malformed record — skip rather than crash, but count it: a dropped
			// record is event loss (decode_failed) the consumer must surface.
			c.decodeFailures.Add(1)
			continue
		}

		c.handler(e)
	}
}

// DecodeFailures returns the cumulative count of malformed records skipped since
// the consumer was created (the decode_failed event-loss stage). Safe to call
// concurrently with Run.
func (c *Consumer) DecodeFailures() uint64 { return c.decodeFailures.Load() }

func nullTerminated(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
