//go:build linux

package main

import (
	"context"
	"encoding/json"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/tracepod/tracepod/internal/container"
	"github.com/tracepod/tracepod/internal/sensor"
	"github.com/tracepod/tracepod/manifest"
)

const debugCtrID = "dbg00000000000000000000000000000000000000000000000000000000000cc"

// debugPodResolver: a Deployment pod with an app container and an ephemeral
// debug container (as kubectl debug adds), status not reported yet.
func debugPodResolver() sensor.WorkloadResolver {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-1",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-rs"}}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25-alpine"}},
			EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name: "debugger-x1", Image: "busybox:1.37"}}},
		},
	}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-rs",
		OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web"}}}}
	return sensor.NewWorkloadResolverForClient(fake.NewClientset(pod, rs))
}

// blockingResolver holds every ResolveContainer until release is closed, so
// a test can take the stop snapshot before the start-time resolve lands.
type blockingResolver struct {
	sensor.WorkloadResolver
	release chan struct{}
}

func (b *blockingResolver) ResolveContainer(ctx context.Context, ns, pod, id, name string) (sensor.ResolvedContainer, error) {
	<-b.release
	return b.WorkloadResolver.(sensor.WorkloadImageResolver).ResolveContainer(ctx, ns, pod, id, name)
}

func decodePost(t *testing.T, body string) manifest.Manifest {
	t.Helper()
	var m manifest.Manifest
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("decode POST body: %v", err)
	}
	return m
}

// Every snapshot carries the runtime's container name from the start, and
// the kind from the start-time pod read: a sidecar-first pod's app container.
func TestContainerIdentity_NameAndKindOnSnapshots(t *testing.T) {
	r := newRouter(nil, "", "http://127.0.0.1:1", "n", sidecarFirstResolver(t, true), false)
	r.onContainerStart(container.StartInfo{ContainerID: appCtrID, CgroupID: 1, ContainerName: "app",
		Pod: container.PodMeta{Namespace: "ns", Name: "web-1"}})
	if got := r.aggFor(1).Snapshot().ContainerName; got != "app" {
		t.Errorf("container_name before the resolve = %q, want app", got)
	}
	waitResolved(t, r, 1)
	snap := r.aggFor(1).Snapshot()
	if snap.ContainerName != "app" || snap.ContainerKind != manifest.ContainerKindRegular || snap.ImageRef != appRef {
		t.Errorf("snapshot identity = (%q, %q, %q), want (app, container, %s)", snap.ContainerName, snap.ContainerKind, snap.ImageRef, appRef)
	}
}

// An ephemeral debug container is marked, also when the terminal snapshot
// was taken before the start-time resolve finished (the flush patches it on,
// as it does the image ref).
func TestContainerIdentity_EphemeralMarkedOnTerminalPost(t *testing.T) {
	srv, got, mu := postCapture(t)
	res := &blockingResolver{WorkloadResolver: debugPodResolver(), release: make(chan struct{})}
	r := newRouter(nil, "", srv.URL, "n", res, false)
	pod := container.PodMeta{Namespace: "ns", Name: "web-1"}
	r.onContainerStart(container.StartInfo{ContainerID: debugCtrID, CgroupID: 7, ContainerName: "debugger-x1", Pod: pod})
	r.onContainerStop(debugCtrID, 7, pod) // terminal snapshot taken now, before the resolve
	close(res.release)
	waitFlushed(t, r)

	mu.Lock()
	defer mu.Unlock()
	if len(*got) != 1 {
		t.Fatalf("POSTs = %d, want 1", len(*got))
	}
	p := (*got)[0]
	if p.path != "/internal/profiles/ns/web" {
		t.Errorf("POST path = %q", p.path)
	}
	m := decodePost(t, p.body)
	if !m.ProfileTerminal {
		t.Error("terminal flag lost")
	}
	if m.ContainerName != "debugger-x1" || m.ContainerKind != manifest.ContainerKindEphemeral || m.ImageRef != "busybox:1.37" {
		t.Errorf("POST identity = (%q, %q, %q), want (debugger-x1, ephemeral, busybox:1.37)", m.ContainerName, m.ContainerKind, m.ImageRef)
	}
}

// A container watched without NRI identity (no name, resolver without
// container identity) posts no container_name or container_kind.
func TestContainerIdentity_UnknownOmitted(t *testing.T) {
	srv, got, mu := postCapture(t)
	r := newRouter(nil, "", srv.URL, "n", &fakeResolver{dep: "web", image: "nginx:1.25"}, false)
	pod := container.PodMeta{Namespace: "ns", Name: "web-1"}
	r.onContainerStart(container.StartInfo{ContainerID: "ctr-anon-000000000000000000000000000000000000000000000000000000", CgroupID: 3, Pod: pod})
	waitStartResolve(t, r, 3)
	r.onContainerStop("ctr-anon-000000000000000000000000000000000000000000000000000000", 3, pod)
	waitFlushed(t, r)
	mu.Lock()
	defer mu.Unlock()
	if len(*got) != 1 {
		t.Fatalf("POSTs = %d, want 1", len(*got))
	}
	m := decodePost(t, (*got)[0].body)
	if m.ContainerName != "" || m.ContainerKind != "" {
		t.Errorf("unknown identity posted as (%q, %q)", m.ContainerName, m.ContainerKind)
	}
}
