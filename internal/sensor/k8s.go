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
// and the image ref of its first container.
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

// NewK8sResolver is a backward-compat alias for NewWorkloadResolver.
func NewK8sResolver() (WorkloadResolver, error) { return NewWorkloadResolver() }

// ResolveWorkload walks the pod's owner references to find its controlling workload.
//
// For Deployment-managed pods: Pod → ReplicaSet → Deployment.
// For StatefulSet-managed pods: Pod → StatefulSet (direct, no ReplicaSet).
//
// Also returns the image ref of the pod's first container (from Status when
// available, falling back to Spec).
func (r *k8sResolver) ResolveWorkload(ctx context.Context, namespace, podName string) (string, string, error) {
	pod, err := r.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return "", "", fmt.Errorf("get pod %s/%s: %w", namespace, podName, err)
	}
	return r.workloadForPod(ctx, pod)
}

// ResolveWorkloadImage implements WorkloadImageResolver: ResolveWorkload plus
// the imageID the same pod read reports for containerID ("" when not yet).
func (r *k8sResolver) ResolveWorkloadImage(ctx context.Context, namespace, podName, containerID string) (string, string, string, error) {
	pod, err := r.client.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return "", "", "", fmt.Errorf("get pod %s/%s: %w", namespace, podName, err)
	}
	imageID := ImageIDForContainer(pod, containerID)
	dep, imageRef, err := r.workloadForPod(ctx, pod)
	return dep, imageRef, imageID, err
}

// workloadForPod resolves the owning workload and first-container image ref
// of an already-fetched pod.
func (r *k8sResolver) workloadForPod(ctx context.Context, pod *corev1.Pod) (string, string, error) {
	namespace := pod.Namespace

	// Best-effort image ref: prefer Status (actual running image incl. digest)
	// then fall back to Spec (declared image).
	imageRef := ""
	if len(pod.Status.ContainerStatuses) > 0 {
		imageRef = pod.Status.ContainerStatuses[0].Image
	}
	if imageRef == "" && len(pod.Spec.Containers) > 0 {
		imageRef = pod.Spec.Containers[0].Image
	}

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
type WorkloadImageResolver interface {
	ResolveWorkloadImage(ctx context.Context, namespace, podName, containerID string) (workloadName, imageRef, imageID string, err error)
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
	if pod == nil || containerID == "" {
		return ""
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
				return cs.ImageID
			}
		}
	}
	return ""
}
