//go:build linux

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/tracepod/tracepod/internal/container"
	"github.com/tracepod/tracepod/internal/sensor"
	"github.com/tracepod/tracepod/manifest"
)

const (
	sidecarCtrID = "side0000000000000000000000000000000000000000000000000000000000aa"
	appCtrID     = "app00000000000000000000000000000000000000000000000000000000000bb"
	sidecarRef   = "example.org/mesh/proxy:1.0"
	appRef       = "docker.io/library/nginx:1.25-alpine"
)

var (
	sidecarImageID = "example.org/mesh/proxy@sha256:" + strings.Repeat("1", 64)
	appImageID     = "docker.io/library/nginx@sha256:" + strings.Repeat("2", 64)
)

// sidecarFirstResolver is the in-cluster resolver over a fake API with a
// Deployment pod whose first container is a sidecar. withStatus controls
// whether the kubelet has reported the containers yet.
func sidecarFirstResolver(t *testing.T, withStatus bool) sensor.WorkloadResolver {
	t.Helper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-1",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-rs"}}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "proxy", Image: sidecarRef},
			{Name: "app", Image: "nginx:1.25-alpine"},
		}},
	}
	if withStatus {
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{
			{Name: "proxy", ContainerID: "containerd://" + sidecarCtrID, Image: sidecarRef, ImageID: sidecarImageID},
			{Name: "app", ContainerID: "containerd://" + appCtrID, Image: appRef, ImageID: appImageID},
		}
	}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-rs",
		OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web"}}}}
	return sensor.NewWorkloadResolverForClient(fake.NewClientset(pod, rs))
}

func waitResolved(t *testing.T, r *cgroupRouter, cg uint64) *postTarget {
	t.Helper()
	r.mu.RLock()
	target := r.targets[cg]
	r.mu.RUnlock()
	if target == nil || target.resolveDone == nil {
		t.Fatal("no start-time resolve was launched")
	}
	select {
	case <-target.resolveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("start-time resolve did not finish")
	}
	return target
}

// The profiled container's image is recorded, not the pod's first
// container's (a sidecar), in every start-time resolve path; the start's
// image digest belongs to the same container as the image ref.
func TestSidecarFirst_ImageOfProfiledContainer(t *testing.T) {
	fastDigestPolls(t)
	nriDigest := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name       string
		withStatus bool
		info       container.StartInfo
		wantRef    string
		wantDigest string
		wantKind   manifest.ImageDigestKind
	}{
		{
			// containerd reports the digest over NRI; the pod status does
			// not list the new container yet: the spec entry is matched by name.
			name: "NRI digest, status not reported yet",
			info: container.StartInfo{ContainerID: appCtrID, ContainerName: "app",
				ImageDigest: nriDigest, ImageDigestKind: manifest.ImageDigestIndexOrManifest},
			wantRef: "nginx:1.25-alpine", wantDigest: nriDigest, wantKind: manifest.ImageDigestIndexOrManifest,
		},
		{
			name: "NRI digest, status lists both containers", withStatus: true,
			info: container.StartInfo{ContainerID: appCtrID, ContainerName: "app",
				ImageDigest: nriDigest, ImageDigestKind: manifest.ImageDigestIndexOrManifest},
			wantRef: appRef, wantDigest: nriDigest, wantKind: manifest.ImageDigestIndexOrManifest,
		},
		{
			// No NRI digest: both the ref and the digest come from the
			// profiled container's status entry in the one start-time read.
			name: "no NRI digest, from the start-time pod read", withStatus: true,
			info:    container.StartInfo{ContainerID: appCtrID, ContainerName: "app"},
			wantRef: appRef, wantDigest: "sha256:" + strings.Repeat("2", 64), wantKind: manifest.ImageDigestIndexOrManifest,
		},
		{
			name: "the sidecar itself keeps its own image", withStatus: true,
			info:    container.StartInfo{ContainerID: sidecarCtrID, ContainerName: "proxy"},
			wantRef: sidecarRef, wantDigest: "sha256:" + strings.Repeat("1", 64), wantKind: manifest.ImageDigestIndexOrManifest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRouter(nil, "", "http://127.0.0.1:1", "n", sidecarFirstResolver(t, tc.withStatus), false)
			tc.info.CgroupID = 1
			tc.info.Pod = container.PodMeta{Namespace: "ns", Name: "web-1"}
			r.onContainerStart(tc.info)
			target := waitResolved(t, r, 1)

			r.mu.RLock()
			dep, ref := target.deployment, target.imageRef
			r.mu.RUnlock()
			if dep != "web" || ref != tc.wantRef {
				t.Errorf("target = (%q, %q), want (web, %q)", dep, ref, tc.wantRef)
			}
			snap := r.aggFor(1).Snapshot()
			if snap.ImageRef != tc.wantRef {
				t.Errorf("manifest image_ref = %q, want %q", snap.ImageRef, tc.wantRef)
			}
			s := snap.ContainerStarts[0]
			if s.ImageDigest != tc.wantDigest || s.ImageDigestKind != tc.wantKind {
				t.Errorf("start digest = (%q, %q), want (%q, %q)", s.ImageDigest, s.ImageDigestKind, tc.wantDigest, tc.wantKind)
			}
		})
	}
}

// The start-time resolve failed and the container stops: the stop path's
// live lookup also selects the profiled container's image.
func TestSidecarFirst_StopFallbackLookup(t *testing.T) {
	res := sidecarFirstResolver(t, true)
	r := newRouter(nil, "", "", "n", res, false)
	target := &postTarget{containerID: appCtrID, containerName: "app", pod: container.PodMeta{Namespace: "ns", Name: "web-1"}}
	rc, err := r.resolveTarget(context.Background(), target, target.pod)
	if err != nil || rc.Workload != "web" || rc.ImageRef != appRef || rc.ImageID != appImageID || rc.Kind != manifest.ContainerKindRegular {
		t.Errorf("resolveTarget = (%+v, %v)", rc, err)
	}
	// Without a name (start missed), the status entry is matched by id.
	target.containerName = ""
	if rc, _ := r.resolveTarget(context.Background(), target, target.pod); rc.ImageRef != appRef {
		t.Errorf("by id only: ref = %q, want %q", rc.ImageRef, appRef)
	}
}
