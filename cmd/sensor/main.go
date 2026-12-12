//go:build linux

// Command sensor attaches BPF kprobes to do_sys_openat2, security_bprm_check,
// and security_mmap_file and streams container file-open events, aggregating
// them into per-container file manifests.
//
// On StopContainer (via NRI hook), a JSON manifest is written to:
//
//	<profile-dir>/<container-id>/files.json
//
// The manifest records every file opened inside the container with its
// observation source, access modes, first/last seen timestamps, and open count.
// Noisy paths (/proc, /sys, /dev, /tmp, *.log) are filtered before aggregation.
//
// The sensor integrates with containerd via NRI. Only containers started through
// the Kubernetes CRI (kubelet → containerd) are profiled. Containers started
// with docker run or nerdctl run bypass NRI and produce no manifest.
//
// If the NRI socket is unreachable (containerd absent or NRI disabled), the
// sensor exits non-zero (so it cannot look healthy while tracing nothing) —
// except in --cgroup-path mode, which does not depend on NRI and keeps
// warning and continuing, for bare-metal debugging runs where cgroups are
// added manually.
//
// Flags:
//
//	--profile-dir <path>     directory for manifest output (default: profiles)
//	--controller-url <url>   Tracepod controller URL; when set, manifests are POSTed
//	                         to the controller instead of written to --profile-dir
//	                         (e.g. http://tracepod-controller.tracepod.svc:8080)
//	--controller-token-file <path>
//	                         file holding a bearer token for --controller-url. When
//	                         set, the file is re-read on every POST (so a rotated
//	                         projected ServiceAccount token is picked up) and sent
//	                         as "Authorization: Bearer <token>". An unreadable or
//	                         empty file fails that POST. Default empty: no
//	                         Authorization header. Ignored without --controller-url.
//	--node-name <name>       node name included in controller POSTs; set automatically
//	                         via the Downward API in DaemonSet deployments
//	--cgroup-path <path>     manually add a cgroup to the allowlist and start a
//	                         userspace aggregator for it (debug/standalone utility;
//	                         useful when NRI is unavailable, e.g. tracing your own
//	                         shell). The resulting profile is written under
//	                         --profile-dir like any other; it is flushed on
//	                         SIGTERM/SIGINT (never "stopped", so the flush is
//	                         always non-terminal), and its adoption provenance is
//	                         deliberately left unreported (untrusted) since the
//	                         sensor cannot prove the cgroup was empty at attach.
//	                         With --controller-url and no pod metadata, the
//	                         profile is not POSTed — this flag is a standalone/
//	                         debug mode, not a K8s adoption path.
//	--namespaces-include <list>
//	                         comma-separated Kubernetes namespaces to profile
//	                         (exact names or globs such as "team-*"). Default
//	                         empty: every namespace. When set, a container whose
//	                         namespace is unknown is not profiled.
//	--namespaces-exclude <list>
//	                         comma-separated namespaces never to profile (exact
//	                         names or globs). Exclude wins over include. An
//	                         out-of-scope container is never added to the
//	                         in-kernel allowlist, so its events are never
//	                         collected, and no profile is written or POSTed for
//	                         it. Both flags apply to containers discovered
//	                         through NRI; the --cgroup-path cgroup has no
//	                         namespace and is always traced.
//	--snapshot-interval <d>  while a container runs, POST a cumulative interim
//	                         profile snapshot (profile_terminal=false) to
//	                         --controller-url every <d>, in addition to the
//	                         terminal POST at container stop. Default 0 (off);
//	                         otherwise must be >= 10s. Ignored without
//	                         --controller-url. Only containers whose owning
//	                         workload is already resolved are posted; each
//	                         container's first snapshot is offset by a
//	                         deterministic jitter within the interval. The
//	                         terminal POST is always the last one for a window.
//	--verbose                print every file-open event to stderr (very noisy;
//	                         for debugging only)
//	--version                print version and exit
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/tracepod/tracepod/internal/container"
	"github.com/tracepod/tracepod/internal/probe"
	"github.com/tracepod/tracepod/internal/ringbuf"
	"github.com/tracepod/tracepod/internal/sensor"
	"github.com/tracepod/tracepod/manifest"
)

// version and commit are set at build time via -ldflags:
//
//	-X main.version=v0.1.0 -X main.commit=abc1234
var (
	version = "dev"
	commit  = "unknown"
)

// nriFailureIsFatal reports whether a failed plugin.Start() should stop the
// sensor. Manual --cgroup-path mode never adopts containers through NRI, so
// a failure there is unaffected and only warns; every other mode has no other
// way to discover containers, so a failure there must be fatal rather than
// leave the sensor running (and reporting healthy) while tracing nothing.
func nriFailureIsFatal(cgroupPath string) bool {
	return cgroupPath == ""
}

func main() {
	cgroupPath := flag.String("cgroup-path", "", "manually allow this cgroup path (debug)")
	profileDir := flag.String("profile-dir", "profiles", "directory for manifest output")
	controllerURL := flag.String("controller-url", "", "TracePod controller URL for K8s mode (e.g. http://tracepod-controller.tracepod.svc:8080)")
	controllerTokenFile := flag.String("controller-token-file", "", "file holding a bearer token sent to --controller-url as \"Authorization: Bearer\" (re-read on every POST, e.g. a projected ServiceAccount token); empty sends no Authorization header")
	nodeName := flag.String("node-name", "", "node name (set via Downward API in DaemonSet)")
	showVersion := flag.Bool("version", false, "print version and exit")
	verbose := flag.Bool("verbose", false, "print every file-open event to stderr (noisy; for debugging)")
	ringbufBytes := flag.Uint("ringbuf-bytes", 0, "override events ring-buffer size in bytes (0=default 256KB; power of two, page-multiple). Test-only: a tiny value forces event loss for the induced-loss schema-v3 fixture")
	postUnownedNS := flag.String("post-unowned-pods-namespace", "", "DEPRECATED: ignored; owner-less pods are never profiled")
	traceStat := flag.Bool("trace-stat", false, "additionally trace stat-family existence checks (vfs_fstatat kprobe; access mode \"s\", schema v4). Higher event volume — watch event_loss counters")
	snapshotInterval := flag.Duration("snapshot-interval", 0, "while a container runs, POST a cumulative non-terminal profile snapshot at this interval (requires --controller-url; 0 disables; minimum 10s)")
	nsInclude := flag.String("namespaces-include", "", "comma-separated namespaces to profile (exact names or globs, e.g. \"shop,team-*\"); empty = all namespaces")
	nsExclude := flag.String("namespaces-exclude", "", "comma-separated namespaces never to profile (exact names or globs); wins over --namespaces-include")
	flag.Parse()

	if *postUnownedNS != "" {
		fmt.Fprintln(os.Stderr, "sensor: --post-unowned-pods-namespace is deprecated and ignored; owner-less pods are never profiled")
	}

	if err := validateSnapshotInterval(*snapshotInterval); err != nil {
		log.Fatalf("%v", err)
	}
	scope, err := sensor.NewNamespaceScope(*nsInclude, *nsExclude)
	if err != nil {
		log.Fatalf("%v", err)
	}

	if *showVersion {
		fmt.Printf("sensor version %s (commit %s)\n", version, commit)
		os.Exit(0)
	}

	p, err := probe.OpenWith(probe.Options{RingbufBytes: uint32(*ringbufBytes), TraceStat: *traceStat})
	if err != nil {
		log.Fatalf("open probe: %v", err)
	}
	if *ringbufBytes != 0 {
		fmt.Fprintf(os.Stderr, "sensor: events ring buffer overridden to %d bytes (induced-loss test mode)\n", *ringbufBytes)
	}

	// K8s mode: create a workload resolver when --controller-url is set.
	var resolver sensor.WorkloadResolver
	if *controllerURL != "" {
		r, err := sensor.NewWorkloadResolver()
		if err != nil {
			log.Fatalf("K8s resolver: %v — is --controller-url used outside a cluster?", err)
		}
		resolver = r
	}

	// router dispatches ring buffer events to the right per-container aggregator.
	router := newRouter(p, *profileDir, *controllerURL, *nodeName, resolver, *verbose)
	router.scope = scope
	fmt.Fprintf(os.Stderr, "sensor: namespace scope: %s\n", scope)
	switch {
	case *controllerTokenFile != "" && *controllerURL == "":
		fmt.Fprintln(os.Stderr, "sensor: --controller-token-file ignored: it requires --controller-url")
	case *controllerTokenFile != "":
		if _, err := sensor.ReadToken(*controllerTokenFile); err != nil {
			// Not fatal: the kubelet may not have written a projected token
			// yet; every POST re-reads the file and reports its own error.
			fmt.Fprintf(os.Stderr, "sensor: warning: %v\n", err)
		}
		router.controllerTokenFile = *controllerTokenFile
		fmt.Fprintf(os.Stderr, "sensor: controller requests authenticate with the token in %s\n", *controllerTokenFile)
	}
	stopSnapshots := func() {}
	switch {
	case *snapshotInterval > 0 && *controllerURL == "":
		fmt.Fprintln(os.Stderr, "sensor: --snapshot-interval ignored: it requires --controller-url")
	case *snapshotInterval > 0:
		router.snapshotInterval = *snapshotInterval
		stopSnapshots = router.startSnapshots()
		fmt.Fprintf(os.Stderr, "sensor: interim snapshots enabled every %s\n", *snapshotInterval)
	}

	// The consumer must exist before the NRI plugin starts: plugin.Start() runs
	// the Synchronize hook, which adopts already-running containers and creates
	// their aggregators — each aggregator captures an event-loss baseline via
	// router.ReadLoss(), which reads the consumer's decode counter. Wire it now.
	c := ringbuf.New(p.Reader(), router.handle)
	router.consumer = c

	// --cgroup-path: manually allow a single cgroup, bypassing NRI. Must run
	// after router.consumer is set (see comment above): registerManualCgroup
	// creates an aggregator via router.onContainerStart, which captures a
	// loss baseline through router.ReadLoss() — that reads the consumer's
	// decode counter, so the consumer must already exist.
	if *cgroupPath != "" {
		if _, err := registerManualCgroup(router, p, *cgroupPath); err != nil {
			log.Fatalf("%v", err)
		}
	}

	// One shutdown sequence for SIGTERM/SIGINT and for a lost NRI connection:
	// flush every in-flight container profile BEFORE tearing down the probe, so a
	// sensor restart/rollout/node-drain does not silently drop the generation of
	// every currently-tracked container (OSS-5 secondary loss). Closing the ring
	// buffer reader then unblocks consumer.Run(), and main exits with the
	// trigger's status.
	sd := &shutdown{steps: func() {
		// Stop the interim loop first so no interim POST can follow the flush.
		stopSnapshots()
		router.flushAll()
		p.Close()
	}}

	// Connect the NRI plugin so containerd can push container lifecycle events.
	// Outside --cgroup-path mode, NRI is the sensor's only discovery mechanism —
	// a sensor that can't reach it would otherwise sit there tracing nothing
	// while still reporting healthy, so we refuse to run instead (kubelet then
	// surfaces the failure as CrashLoopBackOff). --cgroup-path mode never
	// depends on NRI, so it keeps the warn-and-continue behavior.
	// A lost connection (containerd drops a plugin whose hook overruns its
	// request timeout) runs the shutdown sequence and exits 1, never silently 0.
	plugin := container.NewPlugin(p, router.onContainerStart, router.onContainerStop)
	plugin.SetNamespaceFilter(scope.Allows)
	plugin.SetOnClose(sd.onNRIClosed)
	if err := plugin.Start(); err != nil {
		if nriFailureIsFatal(*cgroupPath) {
			fmt.Fprintf(os.Stderr, "fatal: NRI unavailable (%v) — refusing to run: no containers would be traced. Enable NRI in containerd (docs/KNOWN-LIMITATIONS.md §0.6) or run hack/discovery-probe.sh on this node.\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "warn: NRI unavailable (%v) — no containers will be traced\n", err)
	} else {
		fmt.Fprintln(os.Stderr, "NRI connected — waiting for containers.")
		defer plugin.Stop()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		sd.begin("signal received", 0)
	}()

	if err := c.Run(); err != nil {
		log.Fatalf("consumer: %v", err)
	}
	if code := sd.Code(); code != 0 {
		os.Exit(code)
	}
}

// cgroupRouter maps live cgroup IDs to their per-container aggregators and
// routes ring buffer events to the correct aggregator.
//
// It also implements manifest.LossReader: it owns the userspace event-loss
// counter (untrackedCgroup) and reads the BPF-side (probe) and decode-side
// (consumer) counters, so every aggregator can record a per-window event-loss
// delta (schema v3).
type cgroupRouter struct {
	mu            sync.RWMutex
	aggs          map[uint64]*manifest.Aggregator // cgroupID → aggregator
	ctrToCgroup   map[string]uint64               // containerID → cgroupID (for onStop lookup)
	cgroupFSPath  map[uint64]string               // cgroupID → cgroup filesystem path
	targets       map[uint64]*postTarget          // cgroupID → POST destination (resolved at start)
	denyList      *manifest.DenyList
	profileDir    string
	controllerURL string
	nodeName      string
	// controllerTokenFile, when set, holds the bearer token sent with every
	// controller POST; it is re-read per request (projected tokens rotate).
	controllerTokenFile string
	resolver            sensor.WorkloadResolver // nil in standalone mode
	verbose             bool

	// scope limits profiling to chosen namespaces (--namespaces-include/
	// --namespaces-exclude). The NRI plugin applies it before adoption; the
	// router checks it again at start and at flush, with whatever namespace is
	// known then, so an out-of-scope container is never written or POSTed.
	// nil allows every namespace.
	scope *sensor.NamespaceScope

	// snapshotInterval enables interim snapshots when > 0 (see snapshot.go).
	// now is the clock used for snapshot scheduling; nil means time.Now.
	snapshotInterval time.Duration
	now              func() time.Time

	// allower retires cgroups from the in-kernel allowlist. Held as an interface
	// (satisfied by *probe.Probe) so the shutdown-deny ordering is unit-testable
	// without a live BPF map.
	allower container.CgroupAllower

	// Event-loss instrumentation (schema v3).
	probe           *probe.Probe      // BPF-side counters (reserve/read failures)
	consumer        *ringbuf.Consumer // decode_failed counter; set in main before plugin.Start
	untrackedCgroup atomic.Uint64     // events for an allowed cgroup with no live aggregator

	// flushes delivers captured profiles (file write, workload lookup wait,
	// POST) off the NRI hook goroutine; see flushqueue.go.
	flushes *flushQueue
}

func newRouter(p *probe.Probe, profileDir, controllerURL, nodeName string, resolver sensor.WorkloadResolver, verbose bool) *cgroupRouter {
	// Assign the allower only when p is non-nil: storing a nil *probe.Probe in
	// the interface would produce a non-nil interface holding a nil pointer, so
	// a `!= nil` guard at the call site would pass and then dereference nil.
	// Tests construct routers with no probe.
	var allower container.CgroupAllower
	if p != nil {
		allower = p
	}
	return &cgroupRouter{
		aggs:          make(map[uint64]*manifest.Aggregator),
		ctrToCgroup:   make(map[string]uint64),
		cgroupFSPath:  make(map[uint64]string),
		targets:       make(map[uint64]*postTarget),
		denyList:      manifest.DefaultDenyList(),
		profileDir:    profileDir,
		controllerURL: controllerURL,
		nodeName:      nodeName,
		resolver:      resolver,
		verbose:       verbose,
		probe:         p,
		allower:       allower,
		flushes:       newFlushQueue(flushQueueSize, flushWorkers),
	}
}

// ReadLoss reports the sensor's cumulative, process-wide event-loss counters
// (manifest.LossReader). The in-kernel per-CPU counters span both loss classes —
// the hard bpf_reserve_failed and the tolerated path_read_failed — so it routes
// each by manifest.IsToleratedStage; it then adds the consumer's decode failures
// and the router's untracked-cgroup drops (both hard, userspace). If the in-kernel
// counters cannot be read, BOTH BPF-sourced stages are reported not_instrumented
// rather than as a false zero (schema-v3 zero-is-a-claim rule).
func (r *cgroupRouter) ReadLoss() manifest.LossReport {
	by := make(map[string]uint64, len(manifest.LossStages))
	tol := make(map[string]uint64, len(manifest.ToleratedStages))
	var notInstrumented []string

	bpf, err := r.bpfLossStats()
	if err == nil {
		for k, v := range bpf {
			if manifest.IsToleratedStage(k) {
				tol[k] = v
			} else {
				by[k] = v
			}
		}
	} else {
		fmt.Fprintf(os.Stderr, "sensor: event_loss BPF counters unreadable (%v) — reporting not_instrumented\n", err)
		// Every BPF-sourced stage (hard and tolerated) is uncountable this read.
		notInstrumented = append(notInstrumented,
			manifest.LossStageBPFReserveFailed, manifest.ToleratedStagePathReadFailed)
	}

	if r.consumer != nil {
		by[manifest.LossStageDecodeFailed] = r.consumer.DecodeFailures()
	} else {
		notInstrumented = append(notInstrumented, manifest.LossStageDecodeFailed)
	}

	by[manifest.LossStageUntrackedCgroup] = r.untrackedCgroup.Load()

	return manifest.LossReport{ByStage: by, Tolerated: tol, NotInstrumented: notInstrumented}
}

// postTarget is the cached destination for a container's profile POST. The
// owning workload is resolved at container START — when the pod and its
// ReplicaSet reliably exist — so the stop/flush path can POST without a live K8s
// lookup that races pod/RS garbage collection (OSS-5 boundary A). pod carries the
// namespace/name needed to address the POST; resolved reports whether the
// start-time lookup completed (deployment may legitimately be "" for an untracked
// owner). Unresolved targets fall back to a best-effort live lookup at stop.
type postTarget struct {
	containerID string
	pod         container.PodMeta
	// containerName is the container's name in its pod ("" when unknown):
	// with containerID it selects this container's image, not a sibling's.
	containerName string

	// deployment/imageRef/resolved are written by resolveWorkloadAsync and read
	// by the flush path, both under the router mutex.
	deployment string
	imageRef   string
	// kind is the container's pod spec list (schema v7), from the same
	// resolve; "" when unknown.
	kind     manifest.ContainerKind
	resolved bool

	// resolveDone is non-nil when a start-time async resolve was launched and is
	// closed when it finishes (success or failure). The flush path waits on it —
	// bounded — before falling back to a live lookup, so a container that stops
	// moments after starting still gets its start-time resolution (OSS-5: the
	// live fallback is the path that races pod/ReplicaSet GC).
	resolveDone chan struct{}

	// digestKnown is set once the start's image digest (schema v6) is recorded
	// on the aggregator, so the pod status poll stops.
	digestKnown atomic.Bool

	// postMu serialises every POST for this container (interim and terminal), so
	// snapshots reach the controller in increasing profile_end order and the
	// final flush is always the last one sent. It can be held for a whole POST,
	// so the NRI hook never takes it.
	//
	// snapMu is held only while a snapshot is taken. closed is set under it by
	// captureFlush, together with the final snapshot; an interim snapshot checks
	// it under the same lock, so no interim snapshot is newer than the final one
	// and none starts after the stop.
	postMu sync.Mutex
	snapMu sync.Mutex
	closed bool

	// nextSnapshotAt schedules the next interim snapshot; lastFailLog rate-limits
	// the failure log. Both are guarded by the router mutex.
	nextSnapshotAt time.Time
	lastFailLog    time.Time
}

// bpfLossStats reads the in-kernel per-CPU loss counters, guarding a nil probe
// (used in unit tests that construct a router without a live BPF object) so the
// reader degrades to not_instrumented rather than panicking.
func (r *cgroupRouter) bpfLossStats() (map[string]uint64, error) {
	if r.probe == nil {
		return nil, fmt.Errorf("no probe")
	}
	return r.probe.LossStats()
}

// manualContainerID builds the synthetic container ID for a manually-added
// cgroup (--cgroup-path). onContainerStart's tracking log line does
// info.ContainerID[:12] — real container IDs are 64-hex-char digests, so that
// slice is always safe there, but a bare "manual-<id>" is not: a small cgroup
// ID (e.g. inode 5053 on a freshly booted node) yields "manual-5053", only 11
// bytes, and panics that slice. Zero-padding the numeric part to 5 digits
// makes the "manual-" (7 bytes) + digits (≥5 bytes) result at least 12 bytes
// for any cgroup ID; wider IDs simply produce a longer (still safe) string.
// Digits and a literal dash are filesystem-safe on every target OS, so the
// result is also always safe as a --profile-dir/<id> directory name.
func manualContainerID(cgroupID uint64) string {
	return fmt.Sprintf("manual-%05d", cgroupID)
}

// registerManualCgroup implements --cgroup-path: it resolves path to a cgroup
// ID, registers a userspace aggregator for it via r.onContainerStart, and only
// then allowlists the cgroup in-kernel via allower.AllowCgroup. It returns the
// resolved cgroup ID.
//
// Ordering matters and mirrors the existing NRI invariant (internal/container/
// nri.go, Plugin.adopt): the kprobes start emitting for a cgroup the instant
// AllowCgroup returns, so the aggregator must already exist to receive them —
// otherwise those first events have nowhere to route and are counted as
// untracked_cgroup hard loss (schema v3), exactly the bug this function fixes.
//
// The synthetic container ID (manualContainerID) becomes the
// --profile-dir/<id>/files.json directory name, so it must be filesystem-safe;
// see manualContainerID's doc comment for why it is zero-padded. AdoptionMode
// is deliberately left at its zero value
// (AdoptionUnknown): a manually-added cgroup gives no start-anchoring
// guarantee — the sensor cannot know whether a process was already running in
// it before AllowCgroup, unlike the NRI StartContainer hook, which attaches
// before the runtime execs the entrypoint. ProcessAlreadyRunning is set to true
// for the same reason: it is the conservative (toward-false) choice for
// ProcessStartObserved, since we cannot prove the cgroup was empty at attach.
func registerManualCgroup(r *cgroupRouter, allower container.CgroupAllower, path string) (uint64, error) {
	id, err := container.CgroupIDFromPath(path)
	if err != nil {
		return 0, fmt.Errorf("resolve --cgroup-path %q: %w", path, err)
	}

	r.onContainerStart(container.StartInfo{
		ContainerID:           manualContainerID(id),
		CgroupID:              id,
		CgroupFSPath:          path,
		AttachTime:            time.Now().UTC(),
		ProcessAlreadyRunning: true,
		// AdoptionMode intentionally left unset (AdoptionUnknown) — see doc comment.
		Pod: container.PodMeta{},
	})

	if err := allower.AllowCgroup(id); err != nil {
		return id, fmt.Errorf("allow cgroup %d: %w", id, err)
	}

	fmt.Fprintf(os.Stderr, "manual cgroup: path=%s id=%d\n", path, id)
	return id, nil
}

// onContainerStart is called by the NRI plugin when a container's cgroup ID
// is resolved. A new Aggregator is created for the container, seeded with the
// R2 attach evidence (attach time + whether a process was already running).
//
// In K8s mode it also resolves and caches the owning workload, while the pod and
// ReplicaSet still exist, so the final POST never depends on a live lookup at stop
// time (OSS-5). That resolve is a live K8s API call, so it runs in a background
// goroutine rather than inline: this hook is invoked once per already-running
// container during the NRI Synchronize handshake, which containerd bounds to a ~2s
// deadline. Resolving inline serialised one round-trip per container and blew that
// deadline on busy nodes — containerd then dropped the plugin connection and the NRI
// stub exited the process (silent exit-0 crashloop). The goroutine still starts at
// container START, so it resolves before GC just as OSS-5 requires, while letting
// Synchronize return in milliseconds.
func (r *cgroupRouter) onContainerStart(info container.StartInfo) {
	// The NRI plugin already filters by namespace; this guards other callers.
	// A cgroup without a namespace (--cgroup-path) is always traced.
	if info.Pod.Namespace != "" && !r.scope.Allows(info.Pod.Namespace) {
		return
	}
	agg := manifest.NewAggregator(info.ContainerID, "")
	agg.RecordAttach(info.AttachTime, info.ProcessAlreadyRunning)
	agg.RecordAdoptionMode(info.AdoptionMode)
	// Schema v7: which of the pod's containers this is. The name comes from
	// the runtime now; the kind from the pod read below.
	agg.SetContainerName(info.ContainerName)
	// Schema v6: the image this start runs. The runtime's NRI image is exact
	// and available now; without it, learn it from the pod status below.
	haveDigest := info.ImageDigest != "" &&
		agg.SetStartImageDigest(info.ContainerID, info.ImageDigest, info.ImageDigestKind)
	// Capture the event-loss baseline at window start so the profile reports loss
	// during THIS window (schema v3). The router is the process-wide LossReader.
	agg.SetLossReader(r)

	target := &postTarget{containerID: info.ContainerID, pod: info.Pod, containerName: info.ContainerName}
	if r.snapshotInterval > 0 {
		target.nextSnapshotAt = r.clock().Add(snapshotJitter(info.ContainerID, r.snapshotInterval))
	}

	r.mu.Lock()
	r.aggs[info.CgroupID] = agg
	r.ctrToCgroup[info.ContainerID] = info.CgroupID
	r.cgroupFSPath[info.CgroupID] = info.CgroupFSPath
	r.targets[info.CgroupID] = target
	r.mu.Unlock()

	fmt.Fprintf(os.Stderr, "sensor: tracking  container=%s cgroup=%d startObserved=%t\n",
		info.ContainerID[:12], info.CgroupID, !info.ProcessAlreadyRunning)

	// Resolve the owning workload off the NRI hook goroutine (see doc comment). A
	// failure is non-fatal: target.resolved stays false and the stop path retries
	// with a best-effort live lookup (which only then races GC).
	target.digestKnown.Store(haveDigest)
	if r.controllerURL != "" && r.resolver != nil && info.Pod.Namespace != "" {
		target.resolveDone = make(chan struct{})
		go r.resolveWorkloadAsync(target, agg, info.Pod)
	}
	// Without an NRI digest, poll the pod status. The poll waits for the
	// start-time resolve first: that pod read usually carries the imageID
	// already (always for a container adopted while running), and the two
	// must not compete for the API client's rate limit.
	if !haveDigest && info.Pod.Namespace != "" && info.Pod.Name != "" {
		if ir, ok := r.resolver.(sensor.ContainerImageResolver); ok {
			go r.resolveImageDigestAsync(ir, agg, target, imageDigestPollDelays)
		}
	}
}

// isClosed reports whether the target was flushed for the last time (the
// container stopped or the sensor is shutting down).
func (t *postTarget) isClosed() bool {
	t.snapMu.Lock()
	defer t.snapMu.Unlock()
	return t.closed
}

// recordPodImageID records a pod status imageID as the start's image digest
// and reports whether it was recorded. A repo@sha256 value is the registry
// digest the reference resolved to; a bare digest is the runtime's image ID
// (the config digest), reported when the image has no registry digest (e.g.
// an image loaded into the node rather than pulled).
func (r *cgroupRouter) recordPodImageID(agg *manifest.Aggregator, target *postTarget, imageID string) bool {
	kind := manifest.ImageDigestIndexOrManifest
	if !strings.Contains(imageID, "@") {
		kind = manifest.ImageDigestConfig
	}
	if !agg.SetStartImageDigest(target.containerID, imageID, kind) {
		if r.verbose {
			fmt.Fprintf(os.Stderr, "sensor: pod %s/%s container %s imageID %q not recorded\n",
				target.pod.Namespace, target.pod.Name, target.containerID, imageID)
		}
		return false
	}
	target.digestKnown.Store(true)
	return true
}

// imageDigestPollDelays is the back-off between pod status reads while
// waiting for the kubelet to report a new container's imageID (about a minute
// in all). A variable so tests can shorten it.
var imageDigestPollDelays = []time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
	15 * time.Second, 15 * time.Second, 15 * time.Second,
}

// resolveImageDigestAsync records the image digest of a container start from
// its pod status (containerStatuses[].imageID) when the runtime did not report
// it over NRI. The kubelet fills the status shortly after the container
// starts, so it polls with back-off and gives up quietly: the start record
// then carries no digest, and so do snapshots taken before it resolves. It
// stops as soon as the digest is known (e.g. from the start-time resolve), the
// container has stopped, or the status reports an imageID (even a malformed
// one, which is not recorded).
func (r *cgroupRouter) resolveImageDigestAsync(ir sensor.ContainerImageResolver, agg *manifest.Aggregator, target *postTarget, delays []time.Duration) {
	if target.resolveDone != nil {
		<-target.resolveDone // bounded: its context times out at 10s
	}
	reads := 0
	for _, d := range delays {
		if target.digestKnown.Load() || target.isClosed() {
			return
		}
		time.Sleep(d)
		if target.isClosed() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		imageID, err := ir.ContainerImageID(ctx, target.pod.Namespace, target.pod.Name, target.containerID)
		cancel()
		reads++
		if err != nil || imageID == "" {
			continue
		}
		if r.recordPodImageID(agg, target, imageID) {
			fmt.Fprintf(os.Stderr, "sensor: image digest container=%s from pod status after %d extra read(s)\n",
				shortID(target.containerID), reads)
		}
		return
	}
	if reads > 0 {
		fmt.Fprintf(os.Stderr, "sensor: image digest container=%s not reported by the pod status after %d read(s)\n",
			shortID(target.containerID), reads)
	}
}

// shortID is the 12-character form of a container id used in log lines.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// resolveWorkloadAsync resolves the owning workload for a just-started container
// and records it on the container's postTarget. It writes through the shared
// target pointer (not the cgroup map), so the result reaches the flush path even
// if the container has already stopped — flush waits on target.resolveDone for
// exactly this handoff.
func (r *cgroupRouter) resolveWorkloadAsync(target *postTarget, agg *manifest.Aggregator, pod container.PodMeta) {
	defer close(target.resolveDone)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	rc, err := r.resolveTarget(ctx, target, pod)
	cancel()
	if rc.ImageID != "" && !target.digestKnown.Load() && r.recordPodImageID(agg, target, rc.ImageID) {
		fmt.Fprintf(os.Stderr, "sensor: image digest container=%s from the start-time pod read\n", shortID(target.containerID))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sensor: start-time workload resolve for %s/%s failed (%v) — will retry at stop\n",
			pod.Namespace, pod.Name, err)
		return
	}

	r.mu.Lock()
	target.deployment = rc.Workload
	target.imageRef = rc.ImageRef
	target.kind = rc.Kind
	target.resolved = true
	r.mu.Unlock()
	if rc.ImageRef != "" {
		agg.SetImageRef(rc.ImageRef)
	}
	agg.SetContainerKind(rc.Kind)
}

// resolveTarget resolves the owning workload of target's pod and the image of
// target's own container (not the pod's first container, which may be a
// sidecar), plus the imageID and kind the same pod read reports for it.
// Resolvers without container identity (test fakes) fall back to
// ResolveWorkload.
func (r *cgroupRouter) resolveTarget(ctx context.Context, target *postTarget, pod container.PodMeta) (sensor.ResolvedContainer, error) {
	if wir, ok := r.resolver.(sensor.WorkloadImageResolver); ok {
		return wir.ResolveContainer(ctx, pod.Namespace, pod.Name, target.containerID, target.containerName)
	}
	dep, imageRef, err := r.resolver.ResolveWorkload(ctx, pod.Namespace, pod.Name)
	return sensor.ResolvedContainer{Workload: dep, ImageRef: imageRef}, err
}

// onContainerStop is called by the NRI plugin when a container stops. It runs
// on the NRI hook goroutine, which containerd bounds to its plugin request
// timeout (2s by default): on overrun containerd drops the plugin connection.
// So it only claims the container, takes the final snapshot and queues the
// delivery (manifest write and/or POST to the controller); it never waits on
// the network.
func (r *cgroupRouter) onContainerStop(containerID string, cgroupID uint64, pod container.PodMeta) {
	r.mu.Lock()
	agg, ok := r.aggs[cgroupID]
	target := r.targets[cgroupID]
	delete(r.aggs, cgroupID)
	delete(r.ctrToCgroup, containerID)
	delete(r.cgroupFSPath, cgroupID)
	delete(r.targets, cgroupID)
	r.mu.Unlock()

	if !ok {
		return
	}

	// Prefer the start-time target (pod metadata captured before GC). Fall back to
	// the NRI-supplied pod and a bare target if start tracking somehow missed it.
	if target == nil {
		target = &postTarget{containerID: containerID, pod: pod}
	}
	if target.pod.Namespace == "" {
		target.pod = pod
	}

	job, ok := r.captureFlush(agg, target, true)
	if !ok {
		return
	}
	if !r.flushes.tryEnqueue(job) {
		fmt.Fprintf(os.Stderr, "sensor: WARNING: profile flush queue full (%d) — profile for container %s (%s/%s) dropped\n",
			flushQueueSize, target.containerID, target.pod.Namespace, target.pod.Name)
	}
}

// captureFlush is the fast, synchronous half of a flush: it closes the target
// to interim snapshots and takes the snapshot. It returns the slow half (manifest
// write, waiting for the start-time workload lookup, POST) as a job, or false
// when there is nothing to deliver. The caller must already have claimed the
// container from the router maps, so this is the last word for it.
func (r *cgroupRouter) captureFlush(agg *manifest.Aggregator, target *postTarget, terminal bool) (func(), bool) {
	// Namespace scope, with the namespace known now (NRI may supply it only at
	// stop): an out-of-scope container is neither written nor POSTed.
	if ns := target.pod.Namespace; ns != "" && !r.scope.Allows(ns) {
		target.snapMu.Lock()
		target.closed = true
		target.snapMu.Unlock()
		fmt.Fprintf(os.Stderr, "sensor: container %s in namespace %q is out of scope — profile dropped\n",
			target.containerID, ns)
		return nil, false
	}

	target.snapMu.Lock()
	target.closed = true
	snap := agg.Snapshot()
	if terminal {
		snap = agg.SnapshotFinal()
	}
	target.snapMu.Unlock()

	return func() { r.deliver(agg, target, snap) }, true
}

// deliver is the slow half of a flush: it writes the manifest (standalone mode)
// and/or POSTs it to the controller. It holds target.postMu throughout, so it
// waits for an interim POST already in flight and is always the last POST for
// the container.
func (r *cgroupRouter) deliver(agg *manifest.Aggregator, target *postTarget, snap manifest.Manifest) {
	target.postMu.Lock()
	defer target.postMu.Unlock()

	// Standalone mode: write to profile directory.
	if r.profileDir != "" {
		dir := filepath.Join(r.profileDir, target.containerID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "sensor: create profile dir %s: %v\n", dir, err)
		} else {
			outPath := filepath.Join(dir, "files.json")
			f, err := os.Create(outPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "sensor: create %s: %v\n", outPath, err)
			} else {
				enc := json.NewEncoder(f)
				enc.SetIndent("", "  ")
				if err := enc.Encode(snap); err != nil {
					fmt.Fprintf(os.Stderr, "sensor: write manifest: %v\n", err)
				} else {
					fmt.Fprintf(os.Stderr, "sensor: manifest written → %s\n", outPath)
				}
				f.Close()
			}
		}
	}

	// K8s mode: POST to controller. The owning workload was resolved at container
	// start (target.resolved); we POST from that cache so the stop path never
	// depends on a live K8s lookup that races pod/ReplicaSet GC (OSS-5). Only when
	// start-time resolution did not complete (e.g. a very short-lived container, or
	// a transient API error at start) do we fall back to a best-effort live lookup.
	// Note: we do not rely on pod.Annotations because NRI does not guarantee
	// forwarding of Kubernetes pod annotations in all runtime configurations (e.g. kind).
	if r.controllerURL == "" || target.pod.Namespace == "" {
		return
	}

	// If a start-time resolve is still in flight, wait for it (bounded: its
	// context times out at 10s) rather than racing ahead to the live fallback —
	// the fallback is the path that loses against pod/ReplicaSet GC (OSS-5).
	if target.resolveDone != nil {
		select {
		case <-target.resolveDone:
		case <-time.After(15 * time.Second):
			fmt.Fprintf(os.Stderr, "sensor: start-time resolve for %s/%s did not settle — falling back to live lookup\n",
				target.pod.Namespace, target.pod.Name)
		}
	}

	r.mu.RLock()
	dep, imageRef, kind, resolved := target.deployment, target.imageRef, target.kind, target.resolved
	r.mu.RUnlock()
	if !resolved {
		if r.resolver == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		rc, err := r.resolveTarget(ctx, target, target.pod)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "sensor: K8s lookup failed for %s/%s: %v\n", target.pod.Namespace, target.pod.Name, err)
			return
		}
		dep, imageRef, kind = rc.Workload, rc.ImageRef, rc.Kind
	}
	if dep == "" {
		// Bare pods (no Deployment/StatefulSet owner) are never profiled:
		// cron pods and one-offs would pollute the workload list.
		fmt.Fprintf(os.Stderr, "sensor: pod %s/%s has no tracked workload owner (Deployment/StatefulSet) — skipping POST\n", target.pod.Namespace, target.pod.Name)
		return
	}
	// The snapshot may predate the start-time resolve: put the image ref on it.
	if imageRef != "" {
		agg.SetImageRef(imageRef)
		snap.ImageRef = imageRef // keep this snapshot: re-taking would drop the terminal flag
	}
	if kind.Valid() && snap.ContainerKind == "" {
		agg.SetContainerKind(kind)
		snap.ContainerKind = kind
	}

	if err := r.postSnapshot(context.Background(), target, dep, imageRef, snap); err != nil {
		fmt.Fprintf(os.Stderr, "sensor: POST to controller failed: %v\n", err)
	}
}

// postSnapshot POSTs one snapshot for target to the controller with a 10s
// timeout (bounded further by ctx) and logs success. It is shared by the
// terminal/shutdown flush and the interim loop so URL, timeout and success
// logging live in one place; the caller logs failures.
func (r *cgroupRouter) postSnapshot(ctx context.Context, target *postTarget, dep, imageRef string, snap manifest.Manifest) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := sensor.PostProfile(ctx, r.controllerURL, r.controllerTokenFile, target.pod.Namespace, dep, target.pod.Name, r.nodeName, snap); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "sensor: profile posted → %s/%s image=%s\n", target.pod.Namespace, dep, imageRef)
	return nil
}

// flushAll snapshots and POSTs/writes every currently-tracked container, then
// waits for every queued delivery (including container stops queued before it)
// for at most shutdownDrainTimeout. It is invoked on SIGTERM/SIGINT (and when
// the runtime drops the NRI connection) so a sensor restart, rollout, or node
// drain does not silently drop the in-flight generation of every running
// container (OSS-5 secondary loss). Each container is claimed by deleting it
// from the maps under the lock, so a concurrent onContainerStop cannot
// double-flush.
func (r *cgroupRouter) flushAll() {
	r.flushAllWithin(shutdownDrainTimeout)
}

// flushAllWithin is flushAll with an explicit drain deadline.
func (r *cgroupRouter) flushAllWithin(timeout time.Duration) {
	r.mu.Lock()
	pending := make([]struct {
		agg    *manifest.Aggregator
		target *postTarget
	}, 0, len(r.aggs))
	for cg, agg := range r.aggs {
		target := r.targets[cg]
		if target == nil {
			target = &postTarget{}
		}
		pending = append(pending, struct {
			agg    *manifest.Aggregator
			target *postTarget
		}{agg, target})
		// Deny BEFORE dropping the aggregator. A cgroup that is allowlisted with
		// no live aggregator has its events counted as untracked_cgroup hard
		// loss (see handle), and ReadLoss reports that counter process-wide —
		// so leaving these allowed across the multi-second flush window would
		// attribute fabricated hard loss to every profile flushed after the
		// first. The events are unrecoverable either way once the aggregator is
		// gone; denying keeps them from being counted as loss that never
		// happened. Mirrors the ordering the NRI stop path already uses.
		if r.allower != nil {
			if err := r.allower.DenyCgroup(cg); err != nil {
				// Already-absent keys are expected when a concurrent
				// StopContainer denied this cgroup first; nothing to do.
				if !errors.Is(err, ebpf.ErrKeyNotExist) {
					fmt.Fprintf(os.Stderr, "sensor: flushAll DenyCgroup(%d): %v\n", cg, err)
				}
			}
		}
		delete(r.aggs, cg)
		delete(r.cgroupFSPath, cg)
		delete(r.targets, cg)
	}
	r.ctrToCgroup = make(map[string]uint64)
	r.mu.Unlock()

	if len(pending) > 0 {
		fmt.Fprintf(os.Stderr, "sensor: flushing %d in-flight profile(s) on shutdown\n", len(pending))
	}
	// Capture every snapshot first (fast), then deliver them on the flush
	// workers alongside any container stops still queued, and wait for the lot.
	deadline := time.Now().Add(timeout)
	for _, p := range pending {
		job, ok := r.captureFlush(p.agg, p.target, false)
		if !ok {
			continue
		}
		if !r.flushes.enqueue(job, deadline) {
			fmt.Fprintf(os.Stderr, "sensor: WARNING: shutdown flush for container %s not queued before the deadline — profile lost\n",
				p.target.containerID)
		}
	}
	r.flushes.drain(time.Until(deadline))
}

// handle is called by the ring buffer consumer for every decoded event.
// It dispatches to the appropriate handler based on the event type.
func (r *cgroupRouter) handle(e ringbuf.Event) {
	// The kernel only emits events for allowed cgroups, but the BPF allowlist and
	// the userspace aggregator map can briefly disagree (the race window at
	// container start before onContainerStart registers the aggregator, and
	// in-flight events after stop). An event for a cgroup with no live aggregator
	// is a lost observation — count it (untracked_cgroup, schema v3) before any
	// path filtering, so deliberate denylist drops are NOT counted as loss.
	if r.aggFor(e.CgroupID) == nil {
		r.untrackedCgroup.Add(1)
		return
	}
	switch e.Type {
	case ringbuf.EventTypeOpenat:
		r.handleOpenat(e)
	case ringbuf.EventTypeExecve:
		r.handleExecve(e)
	case ringbuf.EventTypeMmap:
		r.handleMmap(e)
	case ringbuf.EventTypeStat:
		r.handleStat(e)
	}
}

// handleOpenat processes an openat event: filters noise and records the file
// access with the appropriate read/write modes.
//
// The kprobe captures the raw user-space path string. Absolute paths are
// passed directly to cleanPath. Relative paths (e.g. "app.rb" opened via
// openat(AT_FDCWD, "app.rb")) are resolved against the process's CWD by
// reading /proc/<pid>/cwd — the process is still inside the syscall when
// the ring buffer event is consumed, so the /proc entry is always valid.
func (r *cgroupRouter) handleOpenat(e ringbuf.Event) {
	raw := e.Path()
	if raw == "" {
		return
	}

	var path string
	if raw[0] == '/' {
		path = r.cleanPath(raw)
	} else {
		r.mu.RLock()
		cgFSPath := r.cgroupFSPath[e.CgroupID]
		r.mu.RUnlock()
		if cwd := cwdForEvent(e.Pid, cgFSPath); cwd != "" {
			path = r.cleanPath(filepath.Join(cwd, raw))
		}
	}
	if path == "" {
		return
	}

	agg := r.aggFor(e.CgroupID)
	if agg == nil {
		return
	}

	modes := accessModesFromFlags(e.FlagsOrProt)
	agg.RecordFile(path, manifest.SourceDirect, modes, time.Now())
	if r.verbose {
		fmt.Fprintf(os.Stderr, "pid=%d cgroup=%d comm=%s file=%s\n", e.Pid, e.CgroupID, e.Process(), path)
	}
}

// handleExecve processes an execve event: records the binary (and script
// interpreter if different) with the execute access mode.
func (r *cgroupRouter) handleExecve(e ringbuf.Event) {
	binary := r.cleanPath(e.Path())
	if binary == "" {
		return
	}

	agg := r.aggFor(e.CgroupID)
	if agg == nil {
		return
	}

	modes := []manifest.AccessMode{manifest.AccessExecute}
	t := time.Now()
	agg.RecordFile(binary, manifest.SourceDirect, modes, t)
	if r.verbose {
		fmt.Fprintf(os.Stderr, "pid=%d cgroup=%d comm=%s exec=%s\n", e.Pid, e.CgroupID, e.Process(), binary)
	}

	// For scripts with a shebang, also record the interpreter.
	interp := r.cleanPath(e.InterpPath())
	if interp != "" && interp != binary {
		agg.RecordFile(interp, manifest.SourceDirect, modes, t)
		if r.verbose {
			fmt.Fprintf(os.Stderr, "pid=%d cgroup=%d comm=%s exec-interp=%s\n", e.Pid, e.CgroupID, e.Process(), interp)
		}
	}
}

// handleStat processes a stat-family existence check (--trace-stat, schema
// v4). Interpreters prove files are required without opening them — CPython
// stats a module's .py source and loads only the cached pyc — so existence
// checks are load-bearing observations. Relative paths resolve via the same
// CWD machinery as openat.
func (r *cgroupRouter) handleStat(e ringbuf.Event) {
	raw := e.Path()
	if raw == "" {
		return
	}

	var path string
	if raw[0] == '/' {
		path = r.cleanPath(raw)
	} else {
		r.mu.RLock()
		cgFSPath := r.cgroupFSPath[e.CgroupID]
		r.mu.RUnlock()
		if cwd := cwdForEvent(e.Pid, cgFSPath); cwd != "" {
			path = r.cleanPath(filepath.Join(cwd, raw))
		}
	}
	if path == "" {
		return
	}

	agg := r.aggFor(e.CgroupID)
	if agg == nil {
		return
	}

	agg.RecordFile(path, manifest.SourceDirect, []manifest.AccessMode{manifest.AccessStat}, time.Now())
	if r.verbose {
		fmt.Fprintf(os.Stderr, "pid=%d cgroup=%d comm=%s stat=%s\n", e.Pid, e.CgroupID, e.Process(), path)
	}
}

// handleMmap processes a mmap PROT_EXEC event. The BPF probe supplies only the
// filename component (e.g. "libc.so.6") — full path resolution via bpf_d_path
// is unavailable in kprobe context. We correlate by suffix against paths already
// recorded by the openat probe: the dynamic linker always opens a file before
// mapping it, so the full path is guaranteed to exist in the aggregator first.
func (r *cgroupRouter) handleMmap(e ringbuf.Event) {
	basename := e.Path()
	if basename == "" {
		return
	}

	agg := r.aggFor(e.CgroupID)
	if agg == nil {
		return
	}

	agg.MergeAccessModeByBasename(basename, manifest.AccessMmap, time.Now())
}

// cwdForEvent resolves the CWD for the process that emitted the given event.
//
// bpf_get_current_pid_tgid() returns PIDs in the kernel's initial (outermost)
// PID namespace. In production Kubernetes (hostPID:true, no nesting), the
// sensor's /proc uses that same namespace and the direct readlink works.
//
// In nested environments (e.g. kind-in-Lima VM), the sensor's /proc shows
// kind-node-level PIDs while BPF reports Lima VM PIDs. The fallback reads
// cgroup.procs from the container's cgroup directory to obtain a local PID,
// then reads /proc/<local_pid>/cwd. cgroupFSPath must be the absolute path to
// the container's cgroup directory under /sys/fs/cgroup; pass "" to skip.
func cwdForEvent(bpfPid uint32, cgroupFSPath string) string {
	// Production fast path: BPF PID is visible in sensor's /proc.
	if cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", bpfPid)); err == nil {
		return cwd
	}
	// Nested-environment fallback: find a local PID from cgroup.procs.
	if cgroupFSPath == "" {
		return ""
	}
	procsFile := cgroupFSPath + "/cgroup.procs"
	data, err := os.ReadFile(procsFile)
	if err != nil {
		return ""
	}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		localPid, err := strconv.ParseUint(string(line), 10, 32)
		if err != nil {
			continue
		}
		if cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", localPid)); err == nil {
			return cwd
		}
	}
	return ""
}

// cleanPath validates and normalises a kernel-supplied path. Returns "" if the
// path should be discarded (relative, root, or denylist match).
func (r *cgroupRouter) cleanPath(path string) string {
	// kprobe/do_sys_openat2 events may carry relative paths; those are resolved
	// in handleOpenat via /proc/<pid>/cwd before reaching cleanPath.
	// The absolute-path guard here covers the mmap probe (basename-only) and
	// acts as a safety net for any unexpected relative paths.
	if len(path) == 0 || path[0] != '/' {
		return ""
	}
	// Normalise away ".." or "./" components.
	path = filepath.Clean(path)
	if path == "/" || !r.denyList.Allow(path) {
		return ""
	}
	return path
}

// aggFor returns the aggregator for the given cgroup ID, or nil if not tracked.
func (r *cgroupRouter) aggFor(cgroupID uint64) *manifest.Aggregator {
	r.mu.RLock()
	agg, ok := r.aggs[cgroupID]
	r.mu.RUnlock()
	if !ok {
		return nil
	}
	return agg
}

// accessModesFromFlags converts open_how.flags to an AccessMode slice.
// O_RDONLY (0) → r
// O_WRONLY (1) → w
// O_RDWR   (2) → r, w
// O_APPEND adds w regardless of the access mode bits.
func accessModesFromFlags(flags uint64) []manifest.AccessMode {
	const (
		oRDONLY = 0
		oWRONLY = 1
		oRDWR   = 2
		oAPPEND = 0x400
	)
	accMode := flags & 3
	var modes []manifest.AccessMode
	if accMode == oRDONLY || accMode == oRDWR {
		modes = append(modes, manifest.AccessRead)
	}
	if accMode == oWRONLY || accMode == oRDWR || (flags&oAPPEND != 0) {
		modes = append(modes, manifest.AccessWrite)
	}
	return modes
}
