package sensor

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/tracepod/tracepod/manifest"
)

func newResolver(objs ...interface{}) *k8sResolver {
	client := fake.NewClientset()
	ctx := context.Background()
	for _, o := range objs {
		switch v := o.(type) {
		case corev1.Pod:
			_, _ = client.CoreV1().Pods(v.Namespace).Create(ctx, &v, metav1.CreateOptions{})
		case appsv1.ReplicaSet:
			_, _ = client.AppsV1().ReplicaSets(v.Namespace).Create(ctx, &v, metav1.CreateOptions{})
		case appsv1.StatefulSet:
			_, _ = client.AppsV1().StatefulSets(v.Namespace).Create(ctx, &v, metav1.CreateOptions{})
		}
	}
	return &k8sResolver{client: client}
}

// makePod creates a pod owned by a ReplicaSet (the standard Deployment path).
func makePod(ns, name, rsOwner string) corev1.Pod {
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25-alpine"}}},
	}
	if rsOwner != "" {
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rsOwner}}
	}
	return pod
}

// makePodWithOwner creates a pod with an arbitrary owner kind (e.g. "StatefulSet").
func makePodWithOwner(ns, name, ownerKind, ownerName string) corev1.Pod {
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "postgres:16-alpine"}}},
	}
	if ownerKind != "" {
		pod.OwnerReferences = []metav1.OwnerReference{{Kind: ownerKind, Name: ownerName}}
	}
	return pod
}

func makeRS(ns, name, depOwner string) appsv1.ReplicaSet {
	rs := appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
	}
	if depOwner != "" {
		rs.OwnerReferences = []metav1.OwnerReference{{Kind: "Deployment", Name: depOwner}}
	}
	return rs
}

func makeStatefulSet(ns, name string) appsv1.StatefulSet {
	return appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
	}
}

// ── Deployment path tests ─────────────────────────────────────────────────────

func TestWorkloadResolver_Deployment_HappyPath(t *testing.T) {
	r := newResolver(
		makePod("default", "my-pod", "my-rs"),
		makeRS("default", "my-rs", "my-deploy"),
	)
	name, _, err := r.ResolveWorkload(context.Background(), "default", "my-pod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "my-deploy" {
		t.Errorf("want %q, got %q", "my-deploy", name)
	}
}

func TestWorkloadResolver_Deployment_ImageRef(t *testing.T) {
	pod := makePod("default", "my-pod", "my-rs")
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Image: "nginx:1.25-alpine@sha256:abc123"},
	}
	r := newResolver(pod, makeRS("default", "my-rs", "my-deploy"))
	_, imageRef, err := r.ResolveWorkload(context.Background(), "default", "my-pod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if imageRef != "nginx:1.25-alpine@sha256:abc123" {
		t.Errorf("want image from Status, got %q", imageRef)
	}
}

func TestWorkloadResolver_PodHasNoOwner(t *testing.T) {
	r := newResolver(makePod("default", "standalone-pod", ""))
	name, _, err := r.ResolveWorkload(context.Background(), "default", "standalone-pod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "" {
		t.Errorf("want empty workload name for standalone pod, got %q", name)
	}
}

func TestWorkloadResolver_RSHasNoDeploymentOwner(t *testing.T) {
	r := newResolver(
		makePod("default", "my-pod", "standalone-rs"),
		makeRS("default", "standalone-rs", ""),
	)
	name, _, err := r.ResolveWorkload(context.Background(), "default", "my-pod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "" {
		t.Errorf("want empty workload name for standalone RS, got %q", name)
	}
}

func TestWorkloadResolver_PodNotFound(t *testing.T) {
	r := newResolver()
	_, _, err := r.ResolveWorkload(context.Background(), "default", "missing-pod")
	if err == nil {
		t.Fatal("expected error for missing pod, got nil")
	}
}

func TestWorkloadResolver_RSNotFound(t *testing.T) {
	r := newResolver(makePod("default", "my-pod", "ghost-rs"))
	_, _, err := r.ResolveWorkload(context.Background(), "default", "my-pod")
	if err == nil {
		t.Fatal("expected error for missing replicaset, got nil")
	}
}

// ── StatefulSet path tests ────────────────────────────────────────────────────

func TestWorkloadResolver_StatefulSet_HappyPath(t *testing.T) {
	r := newResolver(
		makePodWithOwner("acme-web", "postgres-0", "StatefulSet", "postgres"),
		makeStatefulSet("acme-web", "postgres"),
	)
	name, _, err := r.ResolveWorkload(context.Background(), "acme-web", "postgres-0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "postgres" {
		t.Errorf("want %q, got %q", "postgres", name)
	}
}

func TestWorkloadResolver_StatefulSet_ImageRef(t *testing.T) {
	pod := makePodWithOwner("acme-web", "postgres-0", "StatefulSet", "postgres")
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Image: "postgres:16-alpine"},
	}
	r := newResolver(pod, makeStatefulSet("acme-web", "postgres"))
	name, imageRef, err := r.ResolveWorkload(context.Background(), "acme-web", "postgres-0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "postgres" {
		t.Errorf("want workload name %q, got %q", "postgres", name)
	}
	if imageRef != "postgres:16-alpine" {
		t.Errorf("want image %q, got %q", "postgres:16-alpine", imageRef)
	}
}

func TestWorkloadResolver_StatefulSet_MultiReplica(t *testing.T) {
	// StatefulSet with multiple replicas — each pod should resolve to the same StatefulSet name.
	r := newResolver(
		makePodWithOwner("ns", "redis-0", "StatefulSet", "redis"),
		makePodWithOwner("ns", "redis-1", "StatefulSet", "redis"),
		makeStatefulSet("ns", "redis"),
	)
	for _, podName := range []string{"redis-0", "redis-1"} {
		name, _, err := r.ResolveWorkload(context.Background(), "ns", podName)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", podName, err)
		}
		if name != "redis" {
			t.Errorf("%s: want %q, got %q", podName, "redis", name)
		}
	}
}

func TestWorkloadResolver_StatefulSet_DoesNotLookUpRS(t *testing.T) {
	// StatefulSet pods must NOT trigger a ReplicaSet lookup — the StatefulSet
	// name is returned directly. No RS exists in this fake cluster.
	r := newResolver(
		makePodWithOwner("ns", "kafka-0", "StatefulSet", "kafka"),
		// intentionally no makeStatefulSet — the resolver does not GET it
	)
	name, _, err := r.ResolveWorkload(context.Background(), "ns", "kafka-0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "kafka" {
		t.Errorf("want %q, got %q", "kafka", name)
	}
}

// ── Backward-compat alias tests ───────────────────────────────────────────────

func TestWorkloadResolver_BackwardCompatAlias(t *testing.T) {
	// ResolveDeployment must still work identically (used by existing callers).
	r := newResolver(
		makePod("default", "my-pod", "my-rs"),
		makeRS("default", "my-rs", "my-deploy"),
	)
	dep, _, err := r.ResolveDeployment(context.Background(), "default", "my-pod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dep != "my-deploy" {
		t.Errorf("want %q, got %q", "my-deploy", dep)
	}
}

func TestImageIDForContainer(t *testing.T) {
	pod := &corev1.Pod{Status: corev1.PodStatus{
		ContainerStatuses: []corev1.ContainerStatus{
			{Name: "sidecar", ContainerID: "containerd://aaa", ImageID: "docker.io/library/envoy@sha256:1111"},
			{Name: "app", ContainerID: "containerd://bbb", ImageID: "docker.io/library/nginx@sha256:2222"},
		},
		InitContainerStatuses: []corev1.ContainerStatus{
			{Name: "init", ContainerID: "containerd://ccc", ImageID: "sha256:3333"},
		},
		EphemeralContainerStatuses: []corev1.ContainerStatus{
			{Name: "debug", ContainerID: "containerd://ddd", ImageID: "busybox@sha256:4444"},
		},
	}}
	cases := map[string]string{
		"bbb": "docker.io/library/nginx@sha256:2222",
		"aaa": "docker.io/library/envoy@sha256:1111",
		"ccc": "sha256:3333",
		"ddd": "busybox@sha256:4444",
		"zzz": "", // not reported yet
		"":    "",
		"bb":  "", // no prefix match
	}
	for id, want := range cases {
		if got := ImageIDForContainer(pod, id); got != want {
			t.Errorf("ImageIDForContainer(%q) = %q, want %q", id, got, want)
		}
	}
	if got := ImageIDForContainer(nil, "bbb"); got != "" {
		t.Errorf("nil pod: got %q", got)
	}
}

func TestK8sResolver_ContainerImageID(t *testing.T) {
	pod := makePod("prod", "web-1", "web-rs")
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", ContainerID: "containerd://abc", ImageID: "docker.io/library/nginx@sha256:2222"},
	}
	r := newResolver(pod)
	got, err := r.ContainerImageID(context.Background(), "prod", "web-1", "abc")
	if err != nil || got != "docker.io/library/nginx@sha256:2222" {
		t.Errorf("ContainerImageID = (%q, %v)", got, err)
	}
	if _, err := r.ContainerImageID(context.Background(), "prod", "gone", "abc"); err == nil {
		t.Error("missing pod must return an error")
	}
	var _ ContainerImageResolver = r
}

// resolveImage is ResolveContainer flattened for table tests.
func resolveImage(r *k8sResolver, ctx context.Context, ns, pod, id, name string) (string, string, string, error) {
	rc, err := r.ResolveContainer(ctx, ns, pod, id, name)
	return rc.Workload, rc.ImageRef, rc.ImageID, err
}

func TestK8sResolver_ResolveWorkloadImage(t *testing.T) {
	pod := makePod("prod", "web-1", "web-rs")
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "app", ContainerID: "containerd://abc", ImageID: "docker.io/library/nginx@sha256:2222"},
	}
	rs := appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-rs",
		OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web"}}}}
	r := newResolver(pod, rs)
	dep, _, imageID, err := resolveImage(r, context.Background(), "prod", "web-1", "abc", "app")
	if err != nil || dep != "web" || imageID != "docker.io/library/nginx@sha256:2222" {
		t.Errorf("ResolveContainer = (%q, %q, %v)", dep, imageID, err)
	}
	_, _, imageID, _ = resolveImage(r, context.Background(), "prod", "web-1", "other", "")
	if imageID != "" {
		t.Errorf("unlisted container: imageID %q", imageID)
	}
	var _ WorkloadImageResolver = r
}

// sidecarFirstPod is a Deployment pod whose first container is a sidecar
// (as a mesh proxy injected ahead of the app is), with an init container.
func sidecarFirstPod() corev1.Pod {
	pod := makePod("prod", "web-1", "web-rs")
	pod.Spec.InitContainers = []corev1.Container{{Name: "setup", Image: "busybox:1.36"}}
	pod.Spec.Containers = []corev1.Container{
		{Name: "proxy", Image: "example.org/mesh/proxy:1.0"},
		{Name: "app", Image: "nginx:1.25-alpine"},
	}
	return pod
}

func withSidecarStatuses(pod corev1.Pod) corev1.Pod {
	pod.Status.InitContainerStatuses = []corev1.ContainerStatus{
		{Name: "setup", ContainerID: "containerd://init1", Image: "docker.io/library/busybox:1.36", ImageID: "docker.io/library/busybox@sha256:" + strings.Repeat("3", 64)},
	}
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{
		{Name: "proxy", ContainerID: "containerd://side1", Image: "example.org/mesh/proxy:1.0", ImageID: "example.org/mesh/proxy@sha256:" + strings.Repeat("1", 64)},
		{Name: "app", ContainerID: "containerd://app1", Image: "docker.io/library/nginx:1.25-alpine", ImageID: "docker.io/library/nginx@sha256:" + strings.Repeat("2", 64)},
	}
	return pod
}

func TestK8sResolver_ResolveWorkloadImage_SidecarFirst(t *testing.T) {
	rs := makeRS("prod", "web-rs", "web")
	cases := []struct {
		name               string
		pod                corev1.Pod
		containerID, cname string
		wantRef, wantID    string
		wantKind           manifest.ContainerKind
	}{
		{"status lists the app: matched by id", withSidecarStatuses(sidecarFirstPod()), "app1", "app",
			"docker.io/library/nginx:1.25-alpine", "docker.io/library/nginx@sha256:" + strings.Repeat("2", 64), manifest.ContainerKindRegular},
		{"matched by id without a name", withSidecarStatuses(sidecarFirstPod()), "app1", "",
			"docker.io/library/nginx:1.25-alpine", "docker.io/library/nginx@sha256:" + strings.Repeat("2", 64), manifest.ContainerKindRegular},
		{"sidecar profiled: its own image", withSidecarStatuses(sidecarFirstPod()), "side1", "proxy",
			"example.org/mesh/proxy:1.0", "example.org/mesh/proxy@sha256:" + strings.Repeat("1", 64), manifest.ContainerKindRegular},
		{"status empty at start: matched by name from the spec", sidecarFirstPod(), "app1", "app",
			"nginx:1.25-alpine", "", manifest.ContainerKindRegular},
		{"init container by id", withSidecarStatuses(sidecarFirstPod()), "init1", "setup",
			"docker.io/library/busybox:1.36", "docker.io/library/busybox@sha256:" + strings.Repeat("3", 64), manifest.ContainerKindInit},
		{"init container by name before status", sidecarFirstPod(), "init1", "setup", "busybox:1.36", "", manifest.ContainerKindInit},
		{"unknown container in a multi-container pod: no image, never the first", sidecarFirstPod(), "zzz", "", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newResolver(tc.pod, rs)
			dep, ref, id, err := resolveImage(r, context.Background(), "prod", "web-1", tc.containerID, tc.cname)
			if err != nil || dep != "web" {
				t.Fatalf("dep=%q err=%v", dep, err)
			}
			if ref != tc.wantRef || id != tc.wantID {
				t.Errorf("got ref=%q imageID=%q, want ref=%q imageID=%q", ref, id, tc.wantRef, tc.wantID)
			}
			rc, _ := r.ResolveContainer(context.Background(), "prod", "web-1", tc.containerID, tc.cname)
			if rc.Kind != tc.wantKind {
				t.Errorf("kind = %q, want %q", rc.Kind, tc.wantKind)
			}
		})
	}
}

// A restarted container's new id is not in the status yet while the status
// still lists the previous instance under the same name: the imageID is only
// taken by id, so it never belongs to the previous instance.
func TestK8sResolver_ResolveWorkloadImage_RestartNotYetReported(t *testing.T) {
	r := newResolver(withSidecarStatuses(sidecarFirstPod()), makeRS("prod", "web-rs", "web"))
	_, ref, id, err := resolveImage(r, context.Background(), "prod", "web-1", "app2", "app")
	if err != nil || ref != "nginx:1.25-alpine" || id != "" {
		t.Errorf("got ref=%q imageID=%q err=%v", ref, id, err)
	}
}

func TestImageRefForContainer_EphemeralAndSingle(t *testing.T) {
	pod := sidecarFirstPod()
	pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debugger", Image: "busybox:1.37"}}}
	if got := ImageRefForContainer(&pod, "eph1", "debugger"); got != "busybox:1.37" {
		t.Errorf("ephemeral by name = %q", got)
	}
	pod.Status.EphemeralContainerStatuses = []corev1.ContainerStatus{{Name: "debugger", ContainerID: "containerd://eph1", Image: "docker.io/library/busybox:1.37"}}
	if got := ImageRefForContainer(&pod, "eph1", ""); got != "docker.io/library/busybox:1.37" {
		t.Errorf("ephemeral by id = %q", got)
	}
	if got := ImageRefForContainer(&pod, "", ""); got != "" {
		t.Errorf("no identity in a multi-container pod = %q, want empty", got)
	}
	single := makePod("prod", "one", "rs")
	if got := ImageRefForContainer(&single, "", ""); got != "nginx:1.25-alpine" {
		t.Errorf("single container without identity = %q", got)
	}
}

// ResolveWorkload has no container identity: it never returns the first
// container's image for a multi-container pod.
func TestWorkloadResolver_SidecarFirst_NoIdentity(t *testing.T) {
	r := newResolver(withSidecarStatuses(sidecarFirstPod()), makeRS("prod", "web-rs", "web"))
	dep, ref, err := r.ResolveWorkload(context.Background(), "prod", "web-1")
	if err != nil || dep != "web" || ref != "" {
		t.Errorf("got dep=%q ref=%q err=%v", dep, ref, err)
	}
}

func TestContainerKindForContainer(t *testing.T) {
	pod := withSidecarStatuses(sidecarFirstPod())
	pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debugger", Image: "busybox:1.37"}}}
	cases := []struct {
		id, name string
		want     manifest.ContainerKind
	}{
		{"app1", "", manifest.ContainerKindRegular},
		{"init1", "", manifest.ContainerKindInit},
		{"", "debugger", manifest.ContainerKindEphemeral},
		{"eph-not-reported", "debugger", manifest.ContainerKindEphemeral},
		{"zzz", "", ""},
	}
	for _, c := range cases {
		if got := ContainerKindForContainer(&pod, c.id, c.name); got != c.want {
			t.Errorf("ContainerKindForContainer(%q, %q) = %q, want %q", c.id, c.name, got, c.want)
		}
	}
	single := makePod("prod", "one", "rs")
	if got := ContainerKindForContainer(&single, "", ""); got != manifest.ContainerKindRegular {
		t.Errorf("single container = %q", got)
	}
}
