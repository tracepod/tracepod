//go:build linux

package main

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

// shutdown runs the sensor's shutdown sequence once, whichever trigger comes
// first: SIGTERM/SIGINT (exit status 0) or a closed NRI connection (status 1).
// The sequence flushes in-flight profiles and closes the probe, which ends the
// ring-buffer consumer and lets main exit with Code.
type shutdown struct {
	once sync.Once
	code atomic.Int32
	// steps flushes and closes; set by main (tests use a fake).
	steps func()
}

// begin runs the shutdown steps (once) and records code as the exit status.
// A second trigger waits for the first to finish and does not change the code.
func (s *shutdown) begin(reason string, code int) {
	s.once.Do(func() {
		s.code.Store(int32(code))
		fmt.Fprintf(os.Stderr, "sensor: %s — flushing in-flight profiles\n", reason)
		if s.steps != nil {
			s.steps()
		}
	})
}

// Code is the exit status recorded by the first trigger (0 if none ran).
func (s *shutdown) Code() int { return int(s.code.Load()) }

// onNRIClosed is the NRI plugin's lost-connection handler: the runtime will
// send no more container events, so the sensor flushes what it has and exits
// non-zero for the restart policy to bring it back.
func (s *shutdown) onNRIClosed() {
	s.begin("NRI connection lost", 1)
}
