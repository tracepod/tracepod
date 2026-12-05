//go:build linux

package container

import "testing"

// A connection closed by the runtime reaches the installed handler; without one
// the process exits with status 1 (the NRI stub's own default is a silent 0).
func TestConnClosed_CallsHandler(t *testing.T) {
	p := NewPlugin(nil, nil, nil)
	called := 0
	p.SetOnClose(func() { called++ })
	p.connClosed()
	if called != 1 {
		t.Fatalf("onClose called %d times, want 1", called)
	}
}

func TestConnClosed_DefaultExitsNonZero(t *testing.T) {
	code := -1
	exit = func(c int) { code = c }
	t.Cleanup(func() { exit = osExitForTests })
	p := NewPlugin(nil, nil, nil)
	p.connClosed()
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}

// The close that follows our own Stop is not a lost connection.
func TestConnClosed_IgnoredAfterStop(t *testing.T) {
	code := -1
	exit = func(c int) { code = c }
	t.Cleanup(func() { exit = osExitForTests })
	p := NewPlugin(nil, nil, nil)
	called := 0
	p.SetOnClose(func() { called++ })
	p.Stop()
	p.connClosed()
	if called != 0 || code != -1 {
		t.Fatalf("after Stop: onClose called %d times, exit code %d; want neither", called, code)
	}
}

var osExitForTests = exit
