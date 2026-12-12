//go:build linux

package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tracepod/tracepod/internal/container"
	"github.com/tracepod/tracepod/internal/sensor"
	"github.com/tracepod/tracepod/manifest"
)

// imageResolver is a fakeResolver that also answers pod-status imageID
// lookups: it returns "" for the first `pending` calls (the kubelet has not
// reported the container yet), then imageID.
type imageResolver struct {
	fakeResolver
	imu     sync.Mutex
	pending int
	imageID string
	lookups int

	// startImageID is what the start-time resolve (ResolveContainer)
	// reports for the container; resolves counts those calls.
	startImageID string
	resolves     int
}

func (f *imageResolver) ResolveContainer(ctx context.Context, ns, pod, _, _ string) (sensor.ResolvedContainer, error) {
	dep, ref, err := f.ResolveWorkload(ctx, ns, pod)
	f.imu.Lock()
	defer f.imu.Unlock()
	f.resolves++
	return sensor.ResolvedContainer{Workload: dep, ImageRef: ref, ImageID: f.startImageID}, err
}

func (f *imageResolver) ContainerImageID(_ context.Context, _, _, _ string) (string, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	f.lookups++
	if f.lookups <= f.pending {
		return "", nil
	}
	return f.imageID, nil
}

func (f *imageResolver) lookupCount() int {
	f.imu.Lock()
	defer f.imu.Unlock()
	return f.lookups
}

func fastDigestPolls(t *testing.T) {
	t.Helper()
	old := imageDigestPollDelays
	imageDigestPollDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { imageDigestPollDelays = old })
}

func startDigest(r *cgroupRouter, cg uint64) manifest.StartEvent {
	r.mu.RLock()
	agg := r.aggs[cg]
	r.mu.RUnlock()
	return agg.Snapshot().ContainerStarts[0]
}

func waitDigest(t *testing.T, r *cgroupRouter, cg uint64) manifest.StartEvent {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := startDigest(r, cg); s.ImageDigest != "" {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("start image digest was never recorded")
	return manifest.StartEvent{}
}

// The NRI digest is recorded at start and the pod status is never read.
func TestImageDigest_FromNRI(t *testing.T) {
	fastDigestPolls(t)
	res := &imageResolver{fakeResolver: fakeResolver{dep: "web"}, imageID: "nginx@sha256:" + strings.Repeat("b", 64)}
	r := newRouter(nil, "", "", "n", res, false)
	d := "sha256:" + strings.Repeat("a", 64)
	r.onContainerStart(container.StartInfo{
		ContainerID: "ctr-nri-0000000000", CgroupID: 1,
		Pod:         container.PodMeta{Namespace: "ns", Name: "web-1"},
		ImageDigest: d, ImageDigestKind: manifest.ImageDigestIndexOrManifest,
	})
	s := startDigest(r, 1)
	if s.ImageDigest != d || s.ImageDigestKind != manifest.ImageDigestIndexOrManifest {
		t.Fatalf("start = %+v, want NRI digest", s)
	}
	time.Sleep(50 * time.Millisecond)
	if n := res.lookupCount(); n != 0 {
		t.Errorf("pod status read %d times although NRI reported the digest", n)
	}
}

// Without an NRI digest the pod status imageID is polled until reported.
func TestImageDigest_FromPodStatus(t *testing.T) {
	fastDigestPolls(t)
	for _, c := range []struct {
		name, imageID string
		want          string
		kind          manifest.ImageDigestKind
	}{
		{"repo digest", "docker.io/library/nginx@sha256:" + strings.Repeat("b", 64), "sha256:" + strings.Repeat("b", 64), manifest.ImageDigestIndexOrManifest},
		{"bare image id", "sha256:" + strings.Repeat("c", 64), "sha256:" + strings.Repeat("c", 64), manifest.ImageDigestConfig},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := &imageResolver{fakeResolver: fakeResolver{dep: "web"}, pending: 2, imageID: c.imageID}
			r := newRouter(nil, "", "", "n", res, false)
			r.onContainerStart(container.StartInfo{
				ContainerID: "ctr-pod-0000000000", CgroupID: 1,
				Pod: container.PodMeta{Namespace: "ns", Name: "web-1"},
			})
			s := waitDigest(t, r, 1)
			if s.ImageDigest != c.want || s.ImageDigestKind != c.kind {
				t.Errorf("start = %+v, want (%s, %s)", s, c.want, c.kind)
			}
			if n := res.lookupCount(); n != 3 {
				t.Errorf("lookups = %d, want 3 (two pending, then reported)", n)
			}
		})
	}
}

// A status that never reports the container, or reports a malformed imageID,
// leaves the start without a digest after a bounded number of reads.
func TestImageDigest_GivesUp(t *testing.T) {
	fastDigestPolls(t)
	for _, c := range []struct {
		name string
		res  *imageResolver
		want int
	}{
		{"never reported", &imageResolver{pending: 1 << 30}, len(imageDigestPollDelays)},
		{"malformed", &imageResolver{imageID: "nginx:1.25"}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRouter(nil, "", "", "n", c.res, false)
			r.onContainerStart(container.StartInfo{
				ContainerID: "ctr-x-000000000000", CgroupID: 1,
				Pod: container.PodMeta{Namespace: "ns", Name: "web-1"},
			})
			deadline := time.Now().Add(5 * time.Second)
			for c.res.lookupCount() < c.want && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			if n := c.res.lookupCount(); n != c.want {
				t.Errorf("lookups = %d, want %d", n, c.want)
			}
			if s := startDigest(r, 1); s.ImageDigest != "" {
				t.Errorf("start = %+v, want no digest", s)
			}
		})
	}
}

// No pod (a --cgroup-path container) or no resolver (standalone mode): nothing
// is polled.
func TestImageDigest_NoPodNoResolver(t *testing.T) {
	fastDigestPolls(t)
	res := &imageResolver{imageID: "sha256:" + strings.Repeat("c", 64)}
	r := newRouter(nil, "", "", "n", res, false)
	r.onContainerStart(container.StartInfo{ContainerID: "ctr-manual-0000000", CgroupID: 1})
	r2 := newRouter(nil, "", "", "n", nil, false)
	r2.onContainerStart(container.StartInfo{ContainerID: "ctr-sa-00000000000", CgroupID: 2,
		Pod: container.PodMeta{Namespace: "ns", Name: "p"}})
	time.Sleep(50 * time.Millisecond)
	if n := res.lookupCount(); n != 0 {
		t.Errorf("lookups = %d, want 0 without a pod", n)
	}
	if s := startDigest(r2, 2); s.ImageDigest != "" {
		t.Errorf("standalone start = %+v, want no digest", s)
	}
}

// The start-time resolve's pod read already lists the container: the digest
// comes from it and the status is never polled.
func TestImageDigest_FromStartResolve(t *testing.T) {
	fastDigestPolls(t)
	res := &imageResolver{fakeResolver: fakeResolver{dep: "web"},
		startImageID: "docker.io/library/nginx@sha256:" + strings.Repeat("d", 64),
		imageID:      "sha256:" + strings.Repeat("e", 64)}
	r := newRouter(nil, "", "http://127.0.0.1:1", "n", res, false)
	r.onContainerStart(container.StartInfo{
		ContainerID: "ctr-resolve-000000", CgroupID: 1,
		Pod: container.PodMeta{Namespace: "ns", Name: "web-1"},
	})
	s := waitDigest(t, r, 1)
	if s.ImageDigest != "sha256:"+strings.Repeat("d", 64) || s.ImageDigestKind != manifest.ImageDigestIndexOrManifest {
		t.Errorf("start = %+v, want the start-resolve digest", s)
	}
	time.Sleep(50 * time.Millisecond)
	if n := res.lookupCount(); n != 0 {
		t.Errorf("status polled %d times although the start resolve reported the imageID", n)
	}
}

// The start-time resolve's pod read does not list the container yet: the poll
// starts after it and records the digest.
func TestImageDigest_PollsAfterStartResolve(t *testing.T) {
	fastDigestPolls(t)
	res := &imageResolver{fakeResolver: fakeResolver{dep: "web"}, pending: 1,
		imageID: "sha256:" + strings.Repeat("e", 64)}
	r := newRouter(nil, "", "http://127.0.0.1:1", "n", res, false)
	r.onContainerStart(container.StartInfo{
		ContainerID: "ctr-resolve-000001", CgroupID: 1,
		Pod: container.PodMeta{Namespace: "ns", Name: "web-1"},
	})
	s := waitDigest(t, r, 1)
	if s.ImageDigestKind != manifest.ImageDigestConfig {
		t.Errorf("start = %+v, want config digest from the poll", s)
	}
	res.imu.Lock()
	resolves, lookups := res.resolves, res.lookups
	res.imu.Unlock()
	if resolves != 1 || lookups != 2 {
		t.Errorf("resolves=%d lookups=%d, want 1 and 2", resolves, lookups)
	}
}

// A stopped container is no longer polled.
func TestImageDigest_StopsWhenContainerStops(t *testing.T) {
	old := imageDigestPollDelays
	imageDigestPollDelays = []time.Duration{time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond}
	t.Cleanup(func() { imageDigestPollDelays = old })

	res := &imageResolver{pending: 1 << 30}
	r := newRouter(nil, "", "", "n", res, false)
	pod := container.PodMeta{Namespace: "ns", Name: "web-1"}
	r.onContainerStart(container.StartInfo{ContainerID: "ctr-stop-000000000", CgroupID: 1, Pod: pod})
	deadline := time.Now().Add(5 * time.Second)
	for res.lookupCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	r.onContainerStop("ctr-stop-000000000", 1, pod)
	r.flushes.waitIdle(5 * time.Second)
	n := res.lookupCount()
	time.Sleep(150 * time.Millisecond)
	if got := res.lookupCount(); got > n+1 {
		t.Errorf("lookups went from %d to %d after the container stopped", n, got)
	}
	if got := res.lookupCount(); got >= len(imageDigestPollDelays) {
		t.Errorf("lookups = %d, the poll ran to completion after the stop", got)
	}
}
