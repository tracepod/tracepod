package ringbuf_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	cilebpf "github.com/cilium/ebpf/ringbuf"

	"github.com/tracepod/tracepod/internal/ringbuf"
)

// mockReader implements ringbuf.Reader using a fixed slice of records.
// After all records are consumed it returns cilebpf.ErrClosed.
type mockReader struct {
	records []cilebpf.Record
	pos     int
}

func (m *mockReader) Read() (cilebpf.Record, error) {
	if m.pos >= len(m.records) {
		return cilebpf.Record{}, cilebpf.ErrClosed
	}
	r := m.records[m.pos]
	m.pos++
	return r, nil
}

func (m *mockReader) Close() error { return nil }

// makeRecord constructs a raw ring buffer record from the given fields.
// eventType should be one of ringbuf.EventTypeOpenat / EventTypeExecve / EventTypeMmap.
// interp is the interpreter path for execve events; pass "" for others.
func makeRecord(eventType uint32, pid uint32, cgroupID uint64, flagsOrProt uint64, comm, filename, interp string) cilebpf.Record {
	var e ringbuf.Event
	e.Type = eventType
	e.Pid = pid
	e.CgroupID = cgroupID
	e.FlagsOrProt = flagsOrProt
	copy(e.Comm[:], comm)
	copy(e.Filename[:], filename)
	copy(e.Interp[:], interp)

	buf := new(bytes.Buffer)
	_ = binary.Write(buf, binary.LittleEndian, e)
	return cilebpf.Record{RawSample: buf.Bytes()}
}

const (
	flagRDONLY uint64 = 0
	flagRDWR   uint64 = 2
)

func TestRun_dispatchesOpenatEvents(t *testing.T) {
	rd := &mockReader{records: []cilebpf.Record{
		makeRecord(ringbuf.EventTypeOpenat, 1234, 4026532156, flagRDONLY, "nginx", "/etc/nginx/nginx.conf", ""),
		makeRecord(ringbuf.EventTypeOpenat, 5678, 4026532200, flagRDWR, "redis-server", "/var/lib/redis/dump.rdb", ""),
	}}

	var got []ringbuf.Event
	c := ringbuf.New(rd, func(e ringbuf.Event) { got = append(got, e) })

	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("got %d events, want 2", len(got))
	}

	if got[0].Type != ringbuf.EventTypeOpenat {
		t.Errorf("event[0].Type: got %d, want EventTypeOpenat", got[0].Type)
	}
	if got[0].Pid != 1234 {
		t.Errorf("event[0].Pid: got %d, want 1234", got[0].Pid)
	}
	if got[0].CgroupID != 4026532156 {
		t.Errorf("event[0].CgroupID: got %d, want 4026532156", got[0].CgroupID)
	}
	if got[0].FlagsOrProt != flagRDONLY {
		t.Errorf("event[0].FlagsOrProt: got %d, want %d", got[0].FlagsOrProt, flagRDONLY)
	}
	if got[0].Path() != "/etc/nginx/nginx.conf" {
		t.Errorf("event[0].Path(): got %q, want /etc/nginx/nginx.conf", got[0].Path())
	}
	if got[0].Process() != "nginx" {
		t.Errorf("event[0].Process(): got %q, want nginx", got[0].Process())
	}

	if got[1].Path() != "/var/lib/redis/dump.rdb" {
		t.Errorf("event[1].Path(): got %q, want /var/lib/redis/dump.rdb", got[1].Path())
	}
	if got[1].FlagsOrProt != flagRDWR {
		t.Errorf("event[1].FlagsOrProt: got %d, want %d", got[1].FlagsOrProt, flagRDWR)
	}
}

func TestRun_dispatchesExecveEvent(t *testing.T) {
	rd := &mockReader{records: []cilebpf.Record{
		// Native ELF binary: interp == filename
		makeRecord(ringbuf.EventTypeExecve, 100, 4026532156, 0, "nginx", "/usr/sbin/nginx", "/usr/sbin/nginx"),
		// Python script: interp is the interpreter, filename is the script
		makeRecord(ringbuf.EventTypeExecve, 101, 4026532156, 0, "python3", "/app/server.py", "/usr/bin/python3"),
	}}

	var got []ringbuf.Event
	c := ringbuf.New(rd, func(e ringbuf.Event) { got = append(got, e) })

	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2", len(got))
	}

	if got[0].Type != ringbuf.EventTypeExecve {
		t.Errorf("event[0].Type: got %d, want EventTypeExecve", got[0].Type)
	}
	if got[0].Path() != "/usr/sbin/nginx" {
		t.Errorf("event[0].Path(): got %q, want /usr/sbin/nginx", got[0].Path())
	}
	if got[0].InterpPath() != "/usr/sbin/nginx" {
		t.Errorf("event[0].InterpPath(): got %q, want /usr/sbin/nginx", got[0].InterpPath())
	}

	if got[1].Path() != "/app/server.py" {
		t.Errorf("event[1].Path(): got %q, want /app/server.py", got[1].Path())
	}
	if got[1].InterpPath() != "/usr/bin/python3" {
		t.Errorf("event[1].InterpPath(): got %q, want /usr/bin/python3", got[1].InterpPath())
	}
}

func TestRun_dispatchesMmapEvent(t *testing.T) {
	const vmFlagsExec uint64 = 0x4 // VM_EXEC
	rd := &mockReader{records: []cilebpf.Record{
		makeRecord(ringbuf.EventTypeMmap, 200, 4026532156, vmFlagsExec, "nginx", "libz.so.1", ""),
	}}

	var got []ringbuf.Event
	c := ringbuf.New(rd, func(e ringbuf.Event) { got = append(got, e) })

	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if got[0].Type != ringbuf.EventTypeMmap {
		t.Errorf("event[0].Type: got %d, want EventTypeMmap", got[0].Type)
	}
	if got[0].Path() != "libz.so.1" {
		t.Errorf("event[0].Path(): got %q, want libz.so.1", got[0].Path())
	}
	if got[0].FlagsOrProt != vmFlagsExec {
		t.Errorf("event[0].FlagsOrProt: got %d, want %d", got[0].FlagsOrProt, vmFlagsExec)
	}
}

func TestRun_skipsMalformedRecord(t *testing.T) {
	rd := &mockReader{records: []cilebpf.Record{
		{RawSample: []byte{0x01, 0x02}}, // too short — must be skipped
		makeRecord(ringbuf.EventTypeOpenat, 42, 4026532100, flagRDONLY, "cat", "/etc/passwd", ""),
		{RawSample: []byte{0xff}}, // too short — must be skipped
	}}

	var got []ringbuf.Event
	c := ringbuf.New(rd, func(e ringbuf.Event) { got = append(got, e) })

	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if got[0].Path() != "/etc/passwd" {
		t.Errorf("got path %q, want /etc/passwd", got[0].Path())
	}
	if got[0].Pid != 42 {
		t.Errorf("got pid %d, want 42", got[0].Pid)
	}
	// The two malformed records are the decode_failed event-loss stage (v3).
	if df := c.DecodeFailures(); df != 2 {
		t.Errorf("DecodeFailures(): got %d, want 2", df)
	}
}

func TestRun_emptyReaderReturnsNil(t *testing.T) {
	rd := &mockReader{}
	c := ringbuf.New(rd, func(ringbuf.Event) { t.Error("unexpected handler call") })
	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error on empty reader: %v", err)
	}
}

func TestJoinBase(t *testing.T) {
	cases := []struct {
		name, base, raw, want string
		ok                    bool
	}{
		{"absolute, no base", "", "/etc/passwd", "/etc/passwd", true},
		{"relative, no base", "", "nginx.conf", "", false},
		{"empty raw", "/etc", "", "", false},
		{"empty raw, no base", "", "", "", false},
		{"relative under base", "/etc/nginx", "nginx.conf", "/etc/nginx/nginx.conf", true},
		{"dirfd-relative subpath", "/var/cache", "apk/APKINDEX.tar.gz", "/var/cache/apk/APKINDEX.tar.gz", true},
		{"base is root", "/", "app.rb", "/app.rb", true},
		{"dot", "/srv/app", ".", "/srv/app", true},
		{"dot slash", "/srv/app", "./config.yml", "/srv/app/config.yml", true},
		{"dotdot", "/srv/app/sub", "../config.yml", "/srv/app/config.yml", true},
		{"dotdot above root", "/srv", "../../../etc/passwd", "/etc/passwd", true},
		{"trailing slash in raw", "/proc", "thread-self/fd/", "/proc/thread-self/fd", true},
		{"trailing slash in base", "/usr/lib/", "libz.so.1", "/usr/lib/libz.so.1", true},
		{"RESOLVE_IN_ROOT absolute raw", "/run/x/rootfs", "/etc/hosts", "/run/x/rootfs/etc/hosts", true},
		{"relative base rejected", "etc", "passwd", "", false},
		{"double slashes", "/usr//share", "zoneinfo//UTC", "/usr/share/zoneinfo/UTC", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ringbuf.JoinBase(c.base, c.raw)
			if got != c.want || ok != c.ok {
				t.Fatalf("JoinBase(%q, %q) = (%q, %v), want (%q, %v)", c.base, c.raw, got, ok, c.want, c.ok)
			}
		})
	}
}

// The kernel carries the base directory of a relative openat/stat path in the
// interp field; for execve the same field is the interpreter and must never be
// read as a base.
func TestEvent_BasePathAndResolvedPath(t *testing.T) {
	cases := []struct {
		name     string
		typ      uint32
		filename string
		interp   string
		wantBase string
		wantPath string
		wantOK   bool
	}{
		{"openat relative", ringbuf.EventTypeOpenat, "ca-certificates.list", "/etc/apk/protected_paths.d", "/etc/apk/protected_paths.d", "/etc/apk/protected_paths.d/ca-certificates.list", true},
		{"openat absolute", ringbuf.EventTypeOpenat, "/etc/passwd", "", "", "/etc/passwd", true},
		{"openat relative without base", ringbuf.EventTypeOpenat, "11", "", "", "", false},
		{"stat relative", ringbuf.EventTypeStat, "os.py", "/usr/lib/python3.12", "/usr/lib/python3.12", "/usr/lib/python3.12/os.py", true},
		{"execve interp is not a base", ringbuf.EventTypeExecve, "/app/run.sh", "/bin/sh", "", "/app/run.sh", true},
		{"mmap basename has no base", ringbuf.EventTypeMmap, "libc.so.6", "", "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rd := &mockReader{records: []cilebpf.Record{makeRecord(c.typ, 1, 2, 0, "x", c.filename, c.interp)}}
			var got []ringbuf.Event
			if err := ringbuf.New(rd, func(e ringbuf.Event) { got = append(got, e) }).Run(); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(got) != 1 {
				t.Fatalf("got %d events, want 1", len(got))
			}
			if b := got[0].BasePath(); b != c.wantBase {
				t.Errorf("BasePath() = %q, want %q", b, c.wantBase)
			}
			p, ok := got[0].ResolvedPath()
			if p != c.wantPath || ok != c.wantOK {
				t.Errorf("ResolvedPath() = (%q, %v), want (%q, %v)", p, ok, c.wantPath, c.wantOK)
			}
		})
	}
}
