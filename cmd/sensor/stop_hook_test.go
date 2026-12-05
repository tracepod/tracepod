//go:build linux

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/tracepod/tracepod/internal/container"
	"github.com/tracepod/tracepod/manifest"
)

// hookBudget is well under containerd's default NRI plugin request timeout
// (2s): a StopContainer hook slower than that gets the plugin disconnected.
const hookBudget = 200 * time.Millisecond

// waitFlushed waits for every queued profile delivery of r to finish.
func waitFlushed(t *testing.T, r *cgroupRouter) {
	t.Helper()
	if ok, left := r.flushes.waitIdle(30 * time.Second); !ok {
		t.Fatalf("%d queued flush(es) still pending after 30s", left)
	}
}

// slowReceiver is an ingest endpoint that sleeps before answering each POST.
type slowReceiver struct {
	delay   time.Duration
	release chan struct{} // when non-nil, POSTs block until it is closed
	mu      sync.Mutex
	bodies  []string
	paths   []string
}

func newSlowReceiver(t *testing.T, delay time.Duration, block bool) (*slowReceiver, *httptest.Server) {
	t.Helper()
	sr := &slowReceiver{delay: delay}
	if block {
		sr.release = make(chan struct{})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		if sr.release != nil {
			<-sr.release
		}
		time.Sleep(sr.delay)
		sr.mu.Lock()
		sr.bodies = append(sr.bodies, string(b))
		sr.paths = append(sr.paths, req.URL.Path)
		sr.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	if block {
		// Registered after srv.Close, so it runs first: unblock the handlers
		// so Close does not wait on them.
		t.Cleanup(func() { close(sr.release) })
	}
	return sr, srv
}

func (sr *slowReceiver) count() int {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	return len(sr.bodies)
}

func nriStart(t *testing.T, p *container.Plugin, id, ns, name string) (*api.PodSandbox, *api.Container) {
	t.Helper()
	pod := &api.PodSandbox{Id: "sb-" + id, Namespace: ns, Name: name}
	ctr := &api.Container{Id: id, PodSandboxId: pod.Id, Linux: &api.LinuxContainer{CgroupsPath: "/"}}
	ctx := context.Background()
	if _, _, err := p.CreateContainer(ctx, pod, ctr); err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if err := p.StartContainer(ctx, pod, ctr); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	return pod, ctr
}

func timedStop(t *testing.T, p *container.Plugin, pod *api.PodSandbox, ctr *api.Container) time.Duration {
	t.Helper()
	start := time.Now()
	if _, err := p.StopContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	return time.Since(start)
}

// The StopContainer hook must not wait for the POST: with an ingest endpoint
// that takes 3s to answer, the hook still returns within the budget, and the
// terminal profile is delivered afterwards.
func TestStopHook_ReturnsWhilePOSTIsSlow(t *testing.T) {
	sr, srv := newSlowReceiver(t, 3*time.Second, false)
	r := newRouter(nil, "", srv.URL, "node-1", &fakeResolver{dep: "web", image: "nginx:1.25"}, false)
	p := container.NewPlugin(&countingAllower{}, r.onContainerStart, r.onContainerStop)

	id := "ctr-slowpost0000000000000000000000000000000000000000000000000000"
	pod, ctr := nriStart(t, p, id, "ns1", "web-1")
	waitStartResolve(t, r, rTargetCgroup(t, r, id))

	if d := timedStop(t, p, pod, ctr); d > hookBudget {
		t.Fatalf("StopContainer took %v with a slow ingest endpoint, want < %v", d, hookBudget)
	}
	if n := sr.count(); n != 0 {
		t.Fatalf("POST finished before the hook returned (%d), the hook waited for it", n)
	}
	waitFlushed(t, r)
	if n := sr.count(); n != 1 {
		t.Fatalf("POSTs delivered = %d, want 1", n)
	}
	if !strings.Contains(sr.bodies[0], `"profile_terminal":true`) {
		t.Errorf("delivered profile is not terminal: %s", sr.bodies[0])
	}
}

// The hook must not wait for a start-time workload lookup that is still in
// flight either (the delivery waits up to 15s for it).
func TestStopHook_ReturnsWhileStartResolvePending(t *testing.T) {
	sr, srv := newSlowReceiver(t, 0, false)
	res := &slowResolver{delay: time.Second, dep: "web", image: "nginx:1.25"}
	r := newRouter(nil, "", srv.URL, "node-1", res, false)
	p := container.NewPlugin(&countingAllower{}, r.onContainerStart, r.onContainerStop)

	pod, ctr := nriStart(t, p, "ctr-slowres00000000000000000000000000000000000000000000000000000", "ns1", "web-2")
	if d := timedStop(t, p, pod, ctr); d > hookBudget {
		t.Fatalf("StopContainer took %v with a pending start-time lookup, want < %v", d, hookBudget)
	}
	waitFlushed(t, r)
	if n := sr.count(); n != 1 || sr.paths[0] != "/internal/profiles/ns1/web" {
		t.Fatalf("POSTs = %d %v, want one to /internal/profiles/ns1/web", n, sr.paths)
	}
	res.mu.Lock()
	defer res.mu.Unlock()
	if res.calls != 1 {
		t.Errorf("resolver consulted %d times, want 1 (start-time only)", res.calls)
	}
}

// rTargetCgroup returns the cgroup ID the router tracks for a container.
func rTargetCgroup(t *testing.T, r *cgroupRouter, containerID string) uint64 {
	t.Helper()
	r.mu.RLock()
	defer r.mu.RUnlock()
	cg, ok := r.ctrToCgroup[containerID]
	if !ok {
		t.Fatalf("container %s not tracked", containerID)
	}
	return cg
}

func startResolved(t *testing.T, r *cgroupRouter, id string, cg uint64, ns, name string) {
	t.Helper()
	r.onContainerStart(container.StartInfo{ContainerID: id, CgroupID: cg, Pod: container.PodMeta{Namespace: ns, Name: name}})
	r.aggFor(cg).RecordFile("/bin/app", manifest.SourceDirect, []manifest.AccessMode{manifest.AccessExecute}, time.Now())
	waitStartResolve(t, r, cg)
}

// Stops queued before shutdown and the containers still running at shutdown are
// all delivered by flushAll: it waits for the queue to drain.
func TestFlushQueue_DrainedOnShutdown(t *testing.T) {
	sr, srv := newSlowReceiver(t, 300*time.Millisecond, false)
	r := newRouter(nil, "", srv.URL, "node-1", &fakeResolver{dep: "web", image: "nginx"}, false)
	r.flushes = newFlushQueue(16, 2)

	ids := []string{
		"ctr-q1000000000000000000000000000000000000000000000000000000000",
		"ctr-q2000000000000000000000000000000000000000000000000000000000",
		"ctr-q3000000000000000000000000000000000000000000000000000000000",
		"ctr-q4000000000000000000000000000000000000000000000000000000000",
		"ctr-q5000000000000000000000000000000000000000000000000000000000",
	}
	for i, id := range ids {
		startResolved(t, r, id, uint64(100+i), "ns", "web-"+id[4:6])
	}
	for i := 0; i < 3; i++ { // three stopped: their deliveries are queued
		r.onContainerStop(ids[i], uint64(100+i), container.PodMeta{Namespace: "ns", Name: "web"})
	}
	if n := sr.count(); n == 3 {
		t.Fatal("stops were delivered synchronously")
	}

	r.flushAll() // two still running: non-terminal flush; waits for all five

	if n := sr.count(); n != 5 {
		t.Fatalf("delivered %d profiles after flushAll, want 5", n)
	}
	terminal := 0
	for _, b := range sr.bodies {
		if strings.Contains(b, `"profile_terminal":true`) {
			terminal++
		}
	}
	if terminal != 3 {
		t.Errorf("terminal profiles = %d, want 3", terminal)
	}
}

// The shutdown drain is bounded: an ingest endpoint that never answers cannot
// hold the sensor past the deadline.
func TestFlushQueue_DrainDeadline(t *testing.T) {
	_, srv := newSlowReceiver(t, 0, true)
	r := newRouter(nil, "", srv.URL, "node-1", &fakeResolver{dep: "web", image: "nginx"}, false)
	startResolved(t, r, "ctr-hang00000000000000000000000000000000000000000000000000000000", 200, "ns", "web-h")

	start := time.Now()
	r.flushAllWithin(300 * time.Millisecond)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("flushAllWithin(300ms) returned after %v", d)
	}
	if ok, _ := r.flushes.waitIdle(0); ok {
		t.Fatal("queue reported drained while the POST is still hanging")
	}
}

// A full queue drops the profile (counted and logged) rather than blocking the
// hook.
func TestFlushQueue_OverflowDrops(t *testing.T) {
	q := newFlushQueue(1, 0) // no workers: nothing drains
	var ran atomic.Int32
	if !q.tryEnqueue(func() { ran.Add(1) }) {
		t.Fatal("first enqueue refused")
	}
	if q.tryEnqueue(func() { ran.Add(1) }) {
		t.Fatal("enqueue into a full queue accepted")
	}
	if d := q.dropped.Load(); d != 1 {
		t.Fatalf("dropped = %d, want 1", d)
	}
	if n := q.n.Load(); n != 1 {
		t.Fatalf("pending = %d, want 1", n)
	}

	// Through the router: the second stop is dropped, and the hook returns.
	_, srv := newSlowReceiver(t, 0, false)
	r := newRouter(nil, "", srv.URL, "node-1", &fakeResolver{dep: "web", image: "nginx"}, false)
	r.flushes = newFlushQueue(1, 0)
	startResolved(t, r, "ctr-of1000000000000000000000000000000000000000000000000000000000", 301, "ns", "a")
	startResolved(t, r, "ctr-of2000000000000000000000000000000000000000000000000000000000", 302, "ns", "b")
	start := time.Now()
	r.onContainerStop("ctr-of1000000000000000000000000000000000000000000000000000000000", 301, container.PodMeta{Namespace: "ns", Name: "a"})
	r.onContainerStop("ctr-of2000000000000000000000000000000000000000000000000000000000", 302, container.PodMeta{Namespace: "ns", Name: "b"})
	if d := time.Since(start); d > hookBudget {
		t.Fatalf("stops took %v with a full queue", d)
	}
	if d := r.flushes.dropped.Load(); d != 1 {
		t.Fatalf("router dropped = %d, want 1", d)
	}
}

// A lost NRI connection runs the shutdown flush and exits 1; a later signal
// neither flushes again nor changes the status. A signal first exits 0.
func TestShutdown_NRIClosedExitsNonZero(t *testing.T) {
	runs := 0
	sd := &shutdown{steps: func() { runs++ }}
	sd.onNRIClosed()
	sd.begin("signal received", 0)
	if runs != 1 || sd.Code() != 1 {
		t.Fatalf("runs=%d code=%d, want 1 and 1", runs, sd.Code())
	}

	runs = 0
	sd = &shutdown{steps: func() { runs++ }}
	sd.begin("signal received", 0)
	sd.onNRIClosed()
	if runs != 1 || sd.Code() != 0 {
		t.Fatalf("runs=%d code=%d, want 1 and 0", runs, sd.Code())
	}
}
