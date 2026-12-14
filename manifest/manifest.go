// Package manifest defines the file observation schema written by the sensor
// after profiling a container. Each container produces a profiles/<id>/files.json
// that downstream tools (image factory, AppArmor generator, coverage scorer) consume.
//
// Schema versioning: the profile document carries a top-level integer
// schema_version (see SchemaVersion). Any change to the wire shape of the profile
// — adding/removing/retyping a field, or changing the semantics of an existing
// field — REQUIRES bumping SchemaVersion and committing a new JSON Schema file
// under docs/profile-schema/. The sensor only ever emits the current version.
// See docs/profile-schema/README.md for the full policy and field reference.
package manifest

import "time"

// SchemaVersion is the profile schema version the sensor currently emits.
//
//   - v1 (legacy, string "1"): pre-versioned file-observation manifest. Carried a
//     string schema_version, no coverage markers, no start-event records.
//   - v2 (integer 2): adds the Coverage block (R2 process-start marker,
//     attach/first-exec timestamps) and the ContainerStarts records (R3). The
//     schema_version field changed type from string to integer at this bump.
//   - v3 (integer 3): adds the EventLoss block (top-level event_loss) —
//     per-window event-loss counters so a consumer can refuse "not observed ⇒
//     not loaded" claims from a lossy observation window. No v2 field semantics
//     changed.
//   - v4 (integer 4): adds the "s" access mode (stat-family existence
//     check, emitted only when the sensor runs with --trace-stat) and the
//     "inferred-runtime" observation source (build-time runtime companion
//     rules). Both are additive enum values; no v3 field semantics changed.
//   - v5 (integer 5): adds Coverage.AdoptionMode (how the sensor came
//     to watch this container) and Manifest.ProfileTerminal (whether the window
//     closed because the container stopped, or was cut short). Both exist so a
//     consumer can tell a COMPLETE observation window from a TRUNCATED one.
//     That distinction cannot be derived from timestamps: a truncated window
//     yields *fewer* file observations, so it reads as cleaner than a complete
//     one rather than obviously broken. No v4 field semantics changed.
//   - v6 (integer 6): adds the optional image_digest and
//     image_digest_kind fields to each container_starts record: the digest of
//     the image that container start ran, as the runtime resolved it. A tag can
//     move between starts, so the image_ref alone cannot say which image ran.
//     Both fields are omitted when the sensor could not learn the digest;
//     consumers treat a missing value as unknown. No v5 field semantics changed.
//   - v7 (current, integer 7): adds the optional top-level container_name (the
//     profiled container's name within its pod, as the runtime reports it) and
//     container_kind (container | init | ephemeral, from the pod spec). A pod
//     can run several containers under one workload, so a profile needs both
//     to say which container it describes. Both are omitted when unknown;
//     consumers treat a missing value as unknown. No v6 field semantics changed.
//
// Consumers MUST treat any profile lacking an integer schema_version (i.e. the
// legacy string "1" form, or no field at all) as a legacy v1 profile.
const SchemaVersion = 7

// AdoptionMode records how the sensor came to watch a container. It is the
// provenance of the observation window, and it is what lets a consumer decide
// whether the window can be trusted to cover the container's whole life.
//
// This exists because timestamp comparison cannot answer the question. The
// obvious alternative — compare the sensor's attach time against the pod's
// container StartedAt — fails because Kubernetes serializes StartedAt at
// whole-second resolution (metav1.Time round-trips through time.RFC3339), so
// any threshold must be >= 1s and a container adopted a few hundred
// milliseconds late is indistinguishable from one adopted before it started.
// Provenance answers it exactly, with no clock arithmetic.
type AdoptionMode string

const (
	// AdoptionUnknown is the zero value: the sensor did not record provenance.
	// Consumers MUST treat it as untrusted, the same as a late adoption — it is
	// what every pre-v5 profile reads as.
	AdoptionUnknown AdoptionMode = ""

	// AdoptionNRIStart: the NRI StartContainer hook. The only start-anchored
	// mode available today. containerd blocks on the hook, so the sensor
	// attaches before the workload is signalled to exec — this is the one case
	// where winning the race is guaranteed rather than probable.
	AdoptionNRIStart AdoptionMode = "nri-start"

	// AdoptionNRISync: the NRI Synchronize hook adopting a container that was
	// already running when the sensor started (a restart, rollout, or node
	// drain). The container's early file opens were dropped in-kernel before
	// the sensor attached, so the window is truncated by construction.
	AdoptionNRISync AdoptionMode = "nri-sync"
)

// StartAnchored reports whether the sensor attached before the container's
// workload could have executed, and therefore whether the observation window
// can be trusted to cover the container's whole life.
//
// Unknown provenance is NOT start-anchored. Any future discovery mechanism must
// opt in explicitly rather than inherit trust by default — that bias is the
// point of the field.
func (m AdoptionMode) StartAnchored() bool { return m == AdoptionNRIStart }

// ObservationSource describes how a file was included in the manifest.
// Every FileEntry carries exactly one source. The source is the foundation of
// confidence scoring and AppArmor file-rule generation.
type ObservationSource string

const (
	// SourceDirect means the path appeared in a BPF openat event during profiling.
	// Highest trust — the file was directly observed at runtime.
	SourceDirect ObservationSource = "direct"

	// SourceInferredELF means the path was resolved as a shared library dependency
	// of a direct ELF binary via readelf/ld.so.conf.
	// High trust — necessary for dynamic linking, but depends on resolver correctness.
	SourceInferredELF ObservationSource = "inferred-elf"

	// SourceDirectoryInclusion means the file's parent directory had a direct hit
	// and safe-mode expansion included all directory contents.
	// Medium trust — conservative, may over-include.
	SourceDirectoryInclusion ObservationSource = "directory-inclusion"

	// SourceInferredRuntime means the path was added by a language-runtime
	// companion rule rather than observed directly. Interpreters can prove a
	// file is required without ever open(2)-ing it — CPython stats a module's
	// .py source and then loads only the cached __pycache__/*.pyc, yet refuses
	// that pyc at runtime when the sibling source is missing. Such files never
	// appear as openat events, so the hardener infers them from the files that
	// were observed. High trust — each rule is deterministic and only adds
	// paths that exist in the source image.
	SourceInferredRuntime ObservationSource = "inferred-runtime"

	// SourceManual means the operator explicitly added this path via config or CLI.
	SourceManual ObservationSource = "manual"

	// SourceEnsureDir means an empty directory was explicitly declared by the operator
	// to exist in the hardened image, even if absent from the source image.
	// Written as a tar.TypeDir entry in the OCI layer. Corresponds to --mkdir / type:"directory".
	SourceEnsureDir ObservationSource = "ensure-dir"

	// SourceEnsureFile means an empty file (0 bytes) was explicitly declared by the
	// operator. Written as a tar.TypeReg entry only if the path is absent from the
	// source image. Corresponds to --touch / type:"file" when the file doesn't exist.
	SourceEnsureFile ObservationSource = "ensure-file"
)

// IncludedBecause values of the SourceManual entries the hardener adds by
// itself (not the operator). They never lower the confidence score.
const (
	// IncludedBecauseScratchCompat marks files a FROM-scratch image needs
	// (/etc/passwd, CA bundle, dynamic linker, ...).
	IncludedBecauseScratchCompat = "scratch-compat"
	// IncludedBecauseOSIdentity marks the os-release files kept so
	// vulnerability scanners can identify the distribution release.
	IncludedBecauseOSIdentity = "os-identity"
	// IncludedBecausePackageDB marks the trimmed package database (and the
	// package info files scanners read with it).
	IncludedBecausePackageDB = "package-db"
	// IncludedBecauseRuntimeDir marks the runtime and scratch directories
	// (/run, /tmp, /var/cache/<x>, ...) kept as empty directories so a
	// program can create its pid, socket, temporary and log files there.
	IncludedBecauseRuntimeDir = "runtime-dir"
)

// IsHardenerAdded reports whether a manual entry with this IncludedBecause
// was added by the hardener itself rather than by the operator.
func IsHardenerAdded(includedBecause string) bool {
	switch includedBecause {
	case IncludedBecauseScratchCompat, IncludedBecauseOSIdentity, IncludedBecausePackageDB, IncludedBecauseRuntimeDir:
		return true
	}
	return false
}

// AccessMode records the file-access type observed at the openat call.
// Multiple modes may be set on a single FileEntry if the file was opened
// with different modes across separate opens.
type AccessMode string

const (
	AccessRead    AccessMode = "r" // O_RDONLY or O_RDWR
	AccessWrite   AccessMode = "w" // O_WRONLY or O_RDWR or O_APPEND
	AccessExecute AccessMode = "x" // via execve kprobe
	AccessLink    AccessMode = "l" // hardlink / rename observed
	AccessMmap    AccessMode = "m" // mmap with PROT_EXEC
	AccessStat    AccessMode = "s" // stat-family existence check (--trace-stat, schema v4)
)

// FileEntry is a single file in the manifest. The map key in Manifest.Files
// is the file's absolute path.
type FileEntry struct {
	Source      ObservationSource `json:"source"`
	AccessModes []AccessMode      `json:"access_modes"` // observed open flags
	FirstSeen   time.Time         `json:"first_seen"`
	LastSeen    time.Time         `json:"last_seen"`
	Count       uint64            `json:"count"` // 0 for inferred-elf and directory-inclusion entries

	// Audit trail — only set for non-direct sources.
	InferredFrom    string `json:"inferred_from,omitempty"`    // source=inferred-elf: the ELF binary that required this .so; source=inferred-runtime: the observed file that implied this one
	IncludedBecause string `json:"included_because,omitempty"` // source=directory-inclusion: the direct hit that triggered expansion
}

// StartEvent records a single container start the sensor witnessed during the
// profiling window (R3). Each (re)start the sensor observes appends one record,
// so a consumer can count full restarts within the window as
// len(ContainerStarts)-1 for a profile, summing across the profiles emitted for
// a workload for cross-window restart totals.
//
// The sensor only records starts it actually witnessed via the NRI
// StartContainer hook — it does not infer or judge. A start the sensor missed
// (e.g. a container that was already running before the sensor attached) does
// not appear here; that gap is surfaced instead by Coverage.ProcessStartObserved.
//
// ImageDigest (v6) identifies the image this start ran, as the runtime
// resolved it, so a consumer can tell which image ran even when the workload
// was deployed by a mutable tag and the pod is long gone. It is recorded from
// the NRI container image (container runtimes that report it, such as
// containerd 2.4+), else from the pod's containerStatuses[].imageID for this
// container id (DaemonSet mode only). Empty when neither was available before
// the snapshot; ImageDigestKind is then empty too.
type StartEvent struct {
	ContainerID     string          `json:"container_id"`
	Timestamp       time.Time       `json:"timestamp"`
	ImageDigest     string          `json:"image_digest,omitempty"`
	ImageDigestKind ImageDigestKind `json:"image_digest_kind,omitempty"`
}

// Coverage carries the per-container coverage markers a downstream coverage
// scorer needs (schema v2+). The sensor records the raw signals; it does not
// score or interpret them.
type Coverage struct {
	// ProcessStartObserved (R2) is true only when the sensor can demonstrate it
	// observed the container's main process from its first exec — i.e. its cgroup
	// attachment won the NRI startup race (docs/known-limitations.md §1).
	//
	// It is set true ONLY when all of the following hold:
	//   1. the sensor recorded its attach (cgroup added to the BPF allowlist);
	//   2. the container was NOT already running when the sensor attached — i.e.
	//      the sensor learned of it via the NRI StartContainer hook (attaching
	//      before the runtime started the workload), not by adopting an
	//      already-running container at sensor startup (NRI Synchronize), whose
	//      first exec was dropped in-kernel before the sensor attached;
	//   3. the sensor observed at least one exec for the container; and
	//   4. the recorded attach time strictly precedes the first observed exec.
	//
	// Any uncertainty resolves to false: a missing attach record, a container
	// adopted already-running, no observed exec, or non-strict ordering all
	// yield false. A false marker tells the consumer that startup code paths are
	// systematically missing from this profile. A wrongly-true marker would
	// poison every downstream coverage claim, so the bias is deliberate and
	// toward false.
	ProcessStartObserved bool `json:"process_start_observed"`

	// AttachTime is when the sensor added the container's cgroup to the BPF
	// allowlist (the earliest instant any event from this container could be
	// observed). Zero value if the sensor never recorded an attach.
	AttachTime time.Time `json:"attach_time"`

	// FirstExecTime is the timestamp of the first exec event the sensor observed
	// for the container. Nil when no exec was observed during the window.
	FirstExecTime *time.Time `json:"first_exec_time,omitempty"`

	// AdoptionMode (v5) records how the sensor came to watch this container.
	// Empty on pre-v5 profiles, which consumers must treat as untrusted.
	//
	// ProcessStartObserved answers "did we see the first exec"; AdoptionMode
	// answers "could we have". They are not redundant: ProcessStartObserved is
	// derived from a timestamp comparison and can be wrongly true if the
	// entrypoint exec is dropped and a later child exec lands instead.
	// AdoptionMode is recorded directly by the discovery mechanism and cannot.
	AdoptionMode AdoptionMode `json:"adoption_mode,omitempty"`
}

// ContainerKind is the pod spec list a profiled container comes from (v7).
type ContainerKind string

const (
	// ContainerKindRegular is an entry of spec.containers.
	ContainerKindRegular ContainerKind = "container"
	// ContainerKindInit is an entry of spec.initContainers.
	ContainerKindInit ContainerKind = "init"
	// ContainerKindEphemeral is an entry of spec.ephemeralContainers.
	ContainerKindEphemeral ContainerKind = "ephemeral"
)

// Valid reports whether k is one of the defined kinds.
func (k ContainerKind) Valid() bool {
	return k == ContainerKindRegular || k == ContainerKindInit || k == ContainerKindEphemeral
}

// Manifest is the file observation record for one container profiling run.
// Written to profiles/<container-id>/files.json by the sensor on StopContainer
// (standalone mode) or POSTed to the controller (DaemonSet mode).
//
// All timestamps (ProfileStart/End, FileEntry.First/LastSeen, StartEvent and
// Coverage times) are UTC RFC 3339 with nanosecond resolution (R4). They are
// sourced from the sensor host's wall clock (time.Now) at event-processing time,
// so they are suitable for bucketing into intervals but are NOT guaranteed
// strictly monotonic across events: wall-clock adjustments can move them
// backwards. Consumers computing first-seen-unique-path curves should bucket at
// second resolution or coarser and tolerate small non-monotonicities.
type Manifest struct {
	SchemaVersion int    `json:"schema_version"`
	ContainerID   string `json:"container_id"`
	ImageRef      string `json:"image_ref,omitempty"`

	// ContainerName (v7) is the profiled container's name within its pod, as
	// the container runtime reports it (NRI). Empty when unknown (a container
	// watched by --cgroup-path, or a runtime without NRI).
	ContainerName string `json:"container_name,omitempty"`

	// ContainerKind (v7) says which part of the pod spec the container comes
	// from: a regular container, an init container (sidecar init containers
	// included) or an ephemeral container (e.g. one added by kubectl debug,
	// which is not part of the workload's template). Learned from the pod
	// spec in DaemonSet mode; empty when unknown.
	ContainerKind ContainerKind `json:"container_kind,omitempty"`

	ProfileStart time.Time `json:"profile_start"`
	ProfileEnd   time.Time `json:"profile_end"`

	// Coverage holds the v2 coverage markers (R2). Always present.
	Coverage Coverage `json:"coverage"`

	// ProfileTerminal (v5) reports whether this window closed because the
	// container stopped (true) or was cut short while the container was still
	// running (false) — a shutdown flush, or any other mid-life snapshot.
	//
	// Aggregator.Snapshot is deliberately non-terminal: it can be called at any
	// time and the aggregator keeps accumulating afterwards. Without this flag a
	// mid-life snapshot is indistinguishable on the wire from a complete one,
	// because a truncated window produces a well-formed manifest with FEWER file
	// entries. Any consumer treating "files this container did not open" as
	// evidence — image minimisation, downstream validation — MUST require true.
	ProfileTerminal bool `json:"profile_terminal"`

	// ContainerStarts lists the container starts the sensor witnessed during the
	// window (R3), in observation order. Always present; never nil (empty slice
	// when the sensor witnessed no start, e.g. a synthesised/legacy aggregator).
	ContainerStarts []StartEvent `json:"container_starts"`

	// EventLoss carries the v3 per-window event-loss counters. Always present.
	// total==0 is a positive claim ("instrumented everywhere, lost nothing");
	// any nonzero total taints "not observed ⇒ not loaded" conclusions for the
	// whole window. See EventLoss and docs/profile-schema/README.md.
	EventLoss EventLoss `json:"event_loss"`

	Files map[string]FileEntry `json:"files"` // keyed by absolute path
}
