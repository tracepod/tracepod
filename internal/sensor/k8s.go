package sensor

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// WorkloadResolver resolves a pod (namespace, name) to its owning workload name
// and an image ref. Without a container identity the image ref is only known
// for a pod with a single container (see ImageRefForContainer); callers that
// profile one container use WorkloadImageResolver, which names it.
//
// Supported owner chains:
//   - Pod → ReplicaSet → Deployment  (returns Deployment name)
//   - Pod → StatefulSet              (returns StatefulSet name)
//
// Returns ("", imageRef, nil) for pod types not yet tracked:
// DaemonSet pods, Job pods, standalone pods.
type WorkloadResolver interface {
	ResolveWorkload(ctx context.Context, namespace, podName string) (workloadName, imageRef string, err error)
}

// DeploymentResolver is a backward-compat alias kept so existing callers outside
// this package do not break. New code should use WorkloadResolver.
type DeploymentResolver = WorkloadResolver

type k8sResolver struct{ client kubernetes.Interface }

// NewWorkloadResolver creates a resolver using the in-cluster ServiceAccount config.
// Only call this when --controller-url is set (K8s mode).
func NewWorkloadResolver() (WorkloadResolver, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("in-cluster config: %w", err)
	}
	c, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("k8s client: %w", err)
	}
	return &k8sResolver{client: c}, nil
}

// NewWorkloadResolverForClient returns the resolver over an existing client
// (tests use a fake clientset).
func NewWorkloadResolverForClient(c kubernetes.Interface) WorkloadResolver {
	return &k8sResolver{client: c}
}

// NewK8sResolver is a backward-compat alias for NewWorkloadResolver.
func NewK8sResolver() (WorkloadResolver, error) { return NewWorkloadResolver() }

// ResolveWorkload walks the pod's owner references to find its controlling workload.
//
// For Deployment-managed pods: Pod → ReplicaSet → Deployment.
// For StatefulSet-managed pods: Pod → StatefulSet (direct, no ReplicaSet).
//
// Also returns the image ref of the pod's only container; "" for a pod with
// more than one (see ImageRefForContainer).
func (r *k8sResolver) ResolveWorkload(ctx context.Context, namespace, podName string) (string, string, error) {
	pod, err := r.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return "", "", fmt.Errorf("get pod %s/%s: %w", namespace, podName, err)
	}
	return r.workloadForPod(ctx, pod, ImageRefForContainer(pod, "", ""))
}

// ResolveWorkloadImage implements WorkloadImageResolver: the owning workload,
// plus the image ref and imageID of the profiled container, all from one pod
// read. The imageID comes only from the status entry of containerID ("" when
// the kubelet has not reported it yet), so it never belongs to a sibling or
// to an earlier instance of the same container.
func (r *k8sResolver) ResolveWorkloadImage(ctx context.Context, namespace, podName, containerID, containerName string) (string, string, string, error) {
	pod, err := r.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return "", "", "", fmt.Errorf("get pod %s/%s: %w", namespace, podName, err)
	}
	imageID := ImageIDForContainer(pod, containerID)
	dep, imageRef, err := r.workloadForPod(ctx, pod, ImageRefForContainer(pod, containerID, containerName))
	return dep, imageRef, imageID, err
}

// ImageRefForContainer returns the image ref of one container of pod, chosen
// by identity, never by position (the first container is often a sidecar):
//
//  1. the status entry whose runtime id is containerID (its Image, which
//     reflects the image actually running), in the regular, init and
//     ephemeral container statuses;
//  2. else the spec entry named containerName (regular, init or ephemeral
//     container): at container start the kubelet has usually not reported
//     the new container in the status yet;
//  3. else, only when the pod has exactly one container in all, that one.
//
// Otherwise it returns "": no image is better than a sibling's image.
func ImageRefForContainer(pod *corev1.Pod, containerID, containerName string) string {
	if pod == nil {
		return ""
	}
	if cs, ok := statusForContainer(pod, containerID); ok {
		if cs.Image != "" {
			return cs.Image
		}
		if img := specImage(pod, cs.Name); img != "" {
			return img
		}
	}
	if img := specImage(pod, containerName); img != "" {
		return img
	}
	if len(pod.Spec.Containers) == 1 && len(pod.Spec.InitContainers) == 0 && len(pod.Spec.EphemeralContainers) == 0 {
		if len(pod.Status.ContainerStatuses) == 1 && pod.Status.ContainerStatuses[0].Image != "" {
			return pod.Status.ContainerStatuses[0].Image
		}
		return pod.Spec.Containers[0].Image
	}
	return ""
}

// specImage returns the declared image of the container named name (regular,
// init or ephemeral; names are unique across the three in a pod), or "".
func specImage(pod *corev1.Pod, name string) string {
	if name == "" {
		return ""
	}
	for _, c := range pod.Spec.Containers {
		if c.Name == name {
			return c.Image
		}
	}
	for _, c := range pod.Spec.InitContainers {
		if c.Name == name {
			return c.Image
		}
	}
	for _, c := range pod.Spec.EphemeralContainers {
		if c.Name == name {
			return c.Image
		}
	}
	return ""
}

// statusForContainer returns the status entry (regular, init or ephemeral)
// of the container with runtime id containerID. Status container ids carry a
// runtime scheme ("containerd://<id>"); only the part after "://" is compared.
func statusForContainer(pod *corev1.Pod, containerID string) (corev1.ContainerStatus, bool) {
	if pod == nil || containerID == "" {
		return corev1.ContainerStatus{}, false
	}
	lists := [][]corev1.ContainerStatus{
		pod.Status.ContainerStatuses,
		pod.Status.InitContainerStatuses,
		pod.Status.EphemeralContainerStatuses,
	}
	for _, statuses := range lists {
		for _, cs := range statuses {
			id := cs.ContainerID
			if i := strings.Index(id, "://"); i >= 0 {
				id = id[i+3:]
			}
			if id == containerID {
				return cs, true
			}
		}
	}
	return corev1.ContainerStatus{}, false
}

// workloadForPod resolves the owning workload of an already-fetched pod and
// returns it with imageRef.
func (r *k8sResolver) workloadForPod(ctx context.Context, pod *corev1.Pod, imageRef string) (string, string, error) {
	namespace := pod.Namespace

	var rsName string
	for _, ref := range pod.OwnerReferences {
		switch ref.Kind {
		case "ReplicaSet":
			rsName = ref.Name
		case "StatefulSet":
			// StatefulSet pods are owned directly — no ReplicaSet intermediary.
			return ref.Name, imageRef, nil
		}
	}

	// Deployment path: resolve ReplicaSet → Deployment.
	if rsName == "" {
		return "", imageRef, nil
	}
	rs, err := r.client.AppsV1().ReplicaSets(namespace).Get(ctx, rsName, metav1.GetOptions{})
	if err != nil {
		return "", imageRef, fmt.Errorf("get replicaset %s/%s: %w", namespace, rsName, err)
	}
	for _, ref := range rs.OwnerReferences {
		if ref.Kind == "Deployment" {
			return ref.Name, imageRef, nil
		}
	}
	return "", imageRef, nil
}

// ResolveDeployment is a backward-compat alias for ResolveWorkload.
func (r *k8sResolver) ResolveDeployment(ctx context.Context, namespace, podName string) (string, string, error) {
	return r.ResolveWorkload(ctx, namespace, podName)
}

// WorkloadImageResolver is a WorkloadResolver that also returns, from the
// same pod read, the imageID the pod status reports for one container (see
// ContainerImageResolver). The start-time resolve uses it so learning the
// image digest usually costs no extra API call.
//
// containerID and containerName identify the profiled container; imageRef and
// imageID both belong to it (see ImageRefForContainer, ImageIDForContainer).
type WorkloadImageResolver interface {
	ResolveWorkloadImage(ctx context.Context, namespace, podName, containerID, containerName string) (workloadName, imageRef, imageID string, err error)
}

// ContainerImageResolver looks up the image a running container uses, from
// its pod's status. Implemented by the in-cluster resolver; callers check for
// it with a type assertion so test fakes need not implement it.
type ContainerImageResolver interface {
	// ContainerImageID returns containerStatuses[].imageID of the container
	// whose containerID ends in "://<containerID>" (init and ephemeral
	// containers included). It returns "" with a nil error while the kubelet
	// has not reported that container yet.
	ContainerImageID(ctx context.Context, namespace, podName, containerID string) (string, error)
}

// ContainerImageID implements ContainerImageResolver.
func (r *k8sResolver) ContainerImageID(ctx context.Context, namespace, podName, containerID string) (string, error) {
	pod, err := r.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("get pod %s/%s: %w", namespace, podName, err)
	}
	return ImageIDForContainer(pod, containerID), nil
}

// ImageIDForContainer returns the imageID the pod status reports for the
// container with runtime id containerID, or "" when the status does not list
// that container (yet). Status container ids carry a runtime scheme
// ("containerd://<id>"); only the part after "://" is compared.
func ImageIDForContainer(pod *corev1.Pod, containerID string) string {
	cs, _ := statusForContainer(pod, containerID)
	return cs.ImageID
}
