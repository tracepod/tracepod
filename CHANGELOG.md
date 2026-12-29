# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Conventional Commits](https://www.conventionalcommits.org/).

## [Unreleased]

## [0.2.23] - 2026-12-29

### Fixed

- A hardened CPython image printed `Could not find platform independent
  libraries <prefix>` at every start (seen on `python:3.12-alpine`,
  `python:3.12-slim` and Debian's own `python3`). At startup CPython's
  `getpath` stats `<prefix>/lib/python3.N/os.py` to find `sys.prefix`, and
  since 3.11 `os` is a frozen module, so that file is never opened and was not
  in the profile. The runtime companion rules now keep the prefix and
  exec_prefix landmarks for every standard library directory the profile
  touches: `lib/python3.N/os.py` (or a sourceless `os.pyc`) and the
  `lib/python3.N/lib-dynload` directory entry, for `/usr/local`, `/usr`,
  `lib64` and free-threaded `python3.Nt` layouts. Only those paths are added,
  recorded as `inferred-runtime`. Python 3.10 imports `os` from its bytecode
  cache, which the existing pyc-to-source rule already covered.

## [0.2.22] - 2026-12-17

### Fixed

- A file opened relative to a directory was recorded under the wrong path, so
  it was missing from the hardened image. `openat(dirfd, "rel")` ignored the
  dirfd and was joined with the process's cwd, and `AT_FDCWD` paths were joined
  with whatever `/proc/<pid>/cwd` showed when the event was read, after the
  process may have changed directory or exited. Profiles of `nginx:1.27-alpine`
  listed `/APKINDEX.*.tar.gz` and `/ca-certificates.list` instead of
  `/var/cache/apk/APKINDEX.*.tar.gz` and
  `/etc/apk/protected_paths.d/ca-certificates.list`, plus entries such as
  `/5`, `/11`, `/self/setgroups` and `/thread-self/fd` from the container
  runtime's opens under `/proc`. The sensor now resolves the directory a
  relative `openat`/`openat2`/`fstatat` path refers to in the kernel, at
  syscall time (the dirfd's directory, or the cwd for `AT_FDCWD`, walked up to
  the process's root so paths stay container-relative), and joins it with the
  relative path in userspace. `openat2` `RESOLVE_IN_ROOT` paths are resolved
  against the dirfd. An open whose directory cannot be resolved (longer than
  255 bytes, deeper than 32 components, or a kernel read fault) is dropped and
  counted in `event_loss.tolerated.path_read_failed`, never recorded under a
  guessed path; one whose directory lies outside the process's root is not a
  container file and is dropped. The kind e2e runs a fixture that opens files
  only through dirfd- and cwd-relative paths and checks their absolute paths.
  Executables started by a relative path (`cd /app && ./run`) or through
  `execveat(dirfd, "run")` were dropped from the profile (the relative name
  was discarded, and the kernel's `/dev/fd/N/run` name for an `execveat` fell
  under the `/dev` denylist), so the hardened image lacked the binary. The
  exec probe now resolves both against the cwd or the dirfd at exec time and
  records the absolute path; a relative shebang interpreter resolves the
  same way. The e2e fixture also execs binaries by relative path and through
  `execveat`, including `AT_EMPTY_PATH`.
  The probe now uses `bpf_loop()`, so the sensor needs Linux 5.17 or newer
  (every tested kernel, including Amazon Linux 2023's 6.1, already is).

## [0.2.21] - 2026-12-14

### Fixed

- A hardened image could fail to start because a runtime directory was
  removed: nothing beneath `/run` or `/var/cache/nginx` is opened before
  nginx creates its pid file and temp directories, so the profile listed
  neither and nginx exited with `mkdir() "/var/cache/nginx/client_temp"
  failed` / `open() "/run/nginx.pid" failed`. `harden build` now always keeps
  `/run`, `/var/run`, `/tmp`, `/var/tmp`, `/var/log` and the direct
  subdirectories of `/run`, `/var/cache`, `/var/lib` and `/var/log` when the
  source has them, as empty directories with the source's type, mode and
  owner (`/var/run -> ../run` stays a symlink), plus symlinks inside them that
  point into `/dev` (`/var/log/nginx/access.log -> /dev/stdout`). Contents are
  kept only when profiled. They are listed as `Runtime dirs:` and in
  `BuildResult.RuntimeDirs`, recorded with `included_because: "runtime-dir"`,
  and do not lower the confidence score. Tested on `nginx:1.27-alpine` and
  `nginx:1.27`: both now serve requests from the hardened image.
- A package database the workload opened was kept whole, so vulnerability
  scans of the hardened image reported every removed package. The official
  nginx images run `apk` / `dpkg-query` from their entrypoint, so grype found
  the same 286 vulnerabilities in a hardened `nginx:1.27-alpine` as in the
  source image (831 vs 805 for `nginx:1.27`). The apk `installed` file, the
  dpkg `status` file and distroless `status.d` files are now trimmed to the
  retained packages even when opened; only an `--include` covering them (or a
  hand-added manifest entry) keeps them unchanged. The trimmed databases stay
  readable by `apk info` and `dpkg-query`. Measured: 106 vulnerabilities for
  `nginx:1.27-alpine` and 161 for `nginx:1.27`, matching the source scans
  restricted to the retained packages. See docs/os-identity.md.

## [0.2.20] - 2026-12-12

### Added

- Profile schema v7: the optional top-level `container_name` (the profiled
  container's name within its pod, as the runtime reports it over NRI) and
  `container_kind` (`container`, `init` or `ephemeral`, from the pod spec in
  DaemonSet mode). Each container of a pod is profiled separately and its
  profiles are posted under the same workload, so before v7 a consumer could
  not tell an app's profile from a sidecar's. Ephemeral containers (for
  example from `kubectl debug`) are still profiled and posted, now marked
  `ephemeral` so a consumer can leave them out. Both fields are omitted when
  unknown; no v6 field semantics changed.

### Fixed

- In Kubernetes mode the sensor took a profile's `image_ref` from the pod's
  first container, not from the container it profiled. In a multi-container
  pod whose first container is a sidecar (a mesh proxy injected first, a
  logging agent), every container's profile carried the sidecar's image. The
  image is now chosen by the profiled container's identity: its pod status
  entry by container id, else its spec entry by the container name the
  runtime reports, across regular, init and ephemeral containers. When
  neither matches, a pod with one container still uses it and a pod with
  several records no `image_ref` rather than a sibling's. The start's
  `image_digest` already came from the same container (by id) and still
  does, so the two always describe the same container. The schema is
  unchanged.

## [0.2.19] - 2026-12-12

### Fixed

- `ai/candidates` found no candidates for two common crash logs. An absolute
  path on an error line now counts even when unquoted (`fatal:
  /app/startup.conf missing`), and "missing", "fatal", "panic", "does not
  exist", "unable to", "could not" and "can't" now mark error lines; error
  words inside a path (`/usr/bin/missing`) do not. The module named by
  `No module named 'x'` or `cannot import name 'y' from 'x'` is never dropped
  as a generic word, so `ModuleNotFoundError: No module named 'traceback'`
  points at the standard library's `traceback.py`, and `x/__init__.py` matches
  a package. The result cap and the existing ranking are unchanged.

## [0.2.18] - 2026-12-07

### Added

- Profile schema v6: each `container_starts` record can carry
  `image_digest` and `image_digest_kind`, the digest of the image that
  container start ran. The top-level `image_ref` is what the workload asked
  for, often a mutable tag, so it could not say which image a past start ran
  once the tag had moved or the pod was gone. The sensor takes the digest from
  the NRI container image when the runtime reports it (containerd 2.4 and
  later), else, in DaemonSet mode, from the pod's
  `containerStatuses[].imageID` for that container id. `image_digest_kind` is
  `index-or-manifest` (the registry digest the reference resolved to: an index
  for a multi-platform image) or `config` (the image config digest, when the
  image has no registry digest). Both fields are optional and omitted when
  unknown: consumers that ignore unknown fields are unaffected, and a missing
  value means unknown. See `docs/profile-schema/README.md`.

### Changed

- `github.com/containerd/nri` is now v0.12.5 (from v0.8.0), a
  release whose container API carries the image (v0.12.1 added it).

## [0.2.17] - 2026-12-05

### Fixed

- The sensor no longer exits silently when containerd drops its NRI
  connection. The `StopContainer` hook wrote the manifest, waited up to 15s
  for the owning workload lookup and POSTed to `--controller-url` (10s
  timeout) before returning. Under load this overran containerd's NRI plugin
  request timeout (2s by default), containerd closed the connection and the
  NRI library ended the process with status 0 and no log line. Containers
  that started while the sensor was restarting were then adopted as already
  running, so their start was not observed. The hook now only takes the final snapshot and
  queues it; 8 background workers write and POST it. The queue holds 1024
  profiles and logs a warning when one is dropped. Per container, the final
  POST still follows any interim snapshot POST. On `SIGTERM`/`SIGINT` the
  sensor flushes running containers and waits up to 20s for queued
  deliveries. If the NRI connection is lost anyway, the sensor logs an error,
  flushes the same way and exits with status 1.

## [0.2.16] - 2026-11-29

### Changed

- Hardened images now keep the source image's OS identity, so vulnerability
  scanners name the distribution release and find the packages that are
  still in the image. Before, the image had no `/etc/os-release` and no
  package database (nothing opens them at runtime): syft named the OS
  "Debian" with no version, packages found through ELF package notes were
  matched against every Debian release (for example CVE-2022-4899 on
  `libzstd` from `debian:11` data in a Debian 13 image), and libraries without
  a package note were not reported at all. The hardener now keeps
  `/etc/os-release`, the file it points to (`/usr/lib/os-release`, the
  symlink is kept) and `/etc/debian_version`, `/etc/alpine-release`,
  `/etc/redhat-release`, `/etc/system-release`, `/etc/system-release-cpe` when
  present, and writes a trimmed package database that lists only the packages
  with at least one file still in the image: dpkg `status` plus those
  packages' `info/*.md5sums` and `*.conffiles` (distroless `status.d/` files
  are kept per package), or apk `lib/apk/db/installed`. Whole source
  databases are never copied: they list removed packages and produce false
  findings. rpm databases are not trimmed and not kept (os-release only). On
  `debian:12-slim`, `python:3.12-slim` and `postgres:16` builds, grype on the
  hardened image or its SBOM now reports exactly the source image's findings
  for the packages that remain (see [docs/os-identity.md](docs/os-identity.md)).
  The added files take 43-324 KB on those images. Opt out with
  `harden build --no-os-identity` (`BuildOptions.SkipOSIdentity`). Layer
  digests change for every image with an os-release or package database.
  `BuildResult` reports `OSIdentityPaths` and `PackageDB`; the new
  `included_because` values `os-identity` and `package-db` do not lower the
  confidence score.

### Fixed

- The removal manifest no longer reports a package as removed when the image
  keeps its files under a usrmerge spelling (the package owns `/bin/bash`, the
  image keeps `/usr/bin/bash`). Owned paths are now also matched with their
  parent directories resolved in the source tree.

## [0.2.15] - 2026-11-24

### Changed

- SBOM signing no longer uploads to the public transparency log by default.
  `harden build --sbom-sign-key` (and `hardener.GenerateSBOM`) now run
  `cosign sign-blob --tlog-upload=false --yes`, so signing with a key makes no
  network call and works without internet access. Before, cosign v2 sent each
  signature, the public key and the SBOM digest to the public Sigstore log
  (Rekor). Opt in with `--sbom-sign-tlog-upload` or
  `hardener.GenerateSBOMWithOptions(..., SBOMOptions{TlogUpload: true})`.
  Verify key-only signatures with
  `cosign verify-blob --key cosign.pub --insecure-ignore-tlog`.

## [0.2.14] - 2026-11-21

### Fixed

- The hardener can now run as a non-root user. Building an image that contains a file
  without owner read (`/etc/shadow` and `/etc/gshadow` are mode 0000 on RHEL, UBI and
  Amazon Linux; `sudo` is 4111) failed with `create OCI layer: ... permission denied`.
  The staging tree now always gives the calling user read access to files and full
  access to directories, stages device nodes and fifos as placeholders and never
  applies extended attributes to disk, so the ELF resolver, inventory and package scan
  also see every file.
- Hardened layer entries now take their type, mode, owner (uid, gid and names), mtime,
  device numbers and extended attributes from the source layer's tar header instead of
  the staged copy. Before, setuid/setgid/sticky bits were dropped (`/tmp` lost 1777,
  `sudo` lost setuid), every entry was owned by 0:0 with a zero mtime, file
  capabilities such as `security.capability` on `ping` were lost, device nodes and
  fifos became empty regular files, and directories such as `/root` (0550) were written
  as 0755. Root and non-root builds now produce the same layer. Layer digests change
  for the same input compared with earlier releases.
- A whiteout of a directory now removes the whole directory from the staging tree.
- `harden extract` writes files with owner read+write added and without
  setuid/setgid bits, because the staging tree it copies from no longer carries the
  source modes on disk.

## [0.2.13] - 2026-11-15

### Added

- `--namespaces-include` and `--namespaces-exclude` (comma-separated exact names or
  globs such as `team-*`) limit the sensor to chosen Kubernetes namespaces. An empty
  include list means every namespace; exclude wins over include. Out-of-scope containers
  are never added to the in-kernel allowlist, and no profile is written or POSTed for
  them. A container with no known namespace is profiled only when the include list is
  empty; the `--cgroup-path` cgroup is always traced. The effective scope is logged at
  startup. Default: both empty, so every namespace is profiled as before.
- Helm `sensor.namespaces.include` / `sensor.namespaces.exclude` (lists, default empty),
  rendered into the flags only when non-empty.

## [0.2.12] - 2026-11-15

### Added

- `--controller-token-file <path>`: the sensor can authenticate to the configured
  controller URL with a bearer token. The file is re-read on every POST (so a rotated
  projected ServiceAccount token is picked up) and sent as
  `Authorization: Bearer <token>`. Default unset: no header, as before.
- Helm `sensor.controllerToken.{enabled,audience,expirationSeconds}` (default
  `true`, `tracepod-ingest`, `3600`): when `sensor.controllerURL` is set, the chart
  mounts a projected ServiceAccount token for the sensor's ServiceAccount and passes
  `--controller-token-file`. A receiver that checks the token needs no other change on
  the sensor side; one that ignores the header keeps working.

## [0.2.11] - 2026-11-14

### Changed

- The NRI plugin now registers as `tracepod-sensor`; update any containerd log
  filters that matched the old name.

## [0.2.10] - 2026-11-08

### Fixed

- The v0.2.9 release published its binaries but not the arm64 sensor image
  (the build's bpftool download kept failing), so there is no multi-arch
  `tracepod-sensor:v0.2.9` image. v0.2.10 contains the same code as v0.2.9 and
  publishes the image. Use v0.2.10 instead of v0.2.9.
- arm64 sensor image builds no longer download bpftool (unused: arm64 BPF
  objects are committed), and release downloads retry on transient errors.

## [0.2.9] - 2026-11-08

### Deprecated

- `--post-unowned-pods-namespace` (Helm `sensor.postUnownedPodsNamespace`). The
  flag is still accepted so existing DaemonSets keep starting, but it is ignored
  and logs a warning at startup; pods without a Deployment/StatefulSet owner are
  never profiled. The Helm value has been removed from the chart. The flag will
  be removed in a future minor release.

### Added

- `harden diagnose --output <dir> --log <file|->` suggests `--include` (or
  `--mkdir`, for empty directories) flags for a hardened image that fails at
  runtime. It reads the build's `inventory.json` and the container log and only
  suggests paths that exist in the source image and were removed. Paths the log
  names directly are reported deterministically; with a model configured, the
  model can rank the weaker matches, choosing only from that list. Nothing is
  rebuilt automatically.
- `harden explain --output <dir>` summarises what a build removed and kept: path
  counts, the removed packages with the most paths, and removed shells, package
  managers, network tools, docs, test directories and locale data
  (`--manifest` adds kept-path counts by observation source). With a model
  configured it adds a short plain-English summary, checked against the facts it
  was given.
- Both commands work without a model and make no network calls unless
  `TRACEPOD_AI_PROVIDER` is set (`openai-compatible` or `anthropic`; see
  `docs/ai.md`). Credentials come from the environment only and are never
  stored; logs are redacted before they are sent; `--no-ai` turns the model off
  for one run; `--json` prints machine-readable output.
- `harden build --smoke-test` saves the failing container's log to
  `<output>/smoke.log` and prints the matching `harden diagnose` command.

### Fixed

- `harden build` now reports an `--include` path that lies beneath a regular file
  (for example `/srv/foo.php/sub`) in `MissingIncludes` and as a warning. It was
  silently ignored because the lookup failed with ENOTDIR rather than ENOENT.
- `harden build` no longer says an `--include` path "may be created at runtime"
  when it lies beneath a regular file. A missing path gets that hint; a path
  beneath a file is reported as `lies beneath a file (<parent> is not a
  directory); it cannot exist`.

### Changed

- `harden build` prints the number of observed paths skipped because a parent is
  not a directory (new `BuildResult.SkippedProbePaths`), instead of logging them
  only at debug level.

## [0.2.8] - 2026-11-02

### Changed

- The file inventory written by `harden build` (`inventory.json`, and
  `BuildResult.Inventory`) now describes the hardened tree as well as the source
  tree (inventory version 2). The hardened tree is read back from the built layer.
  New per-entry fields: `in_source`, `hardened_type`, `hardened_link_target`.
  Paths that exist only in the hardened layer are listed (with `in_source:
  false`), for example the real `/lib` directory and `/lib/<arch>/libc.so.6`
  produced when a merged-`/usr` image's `/lib -> usr/lib` is accessed through
  the symlink. `in_hardened` is now true whenever the path exists in the layer,
  whatever its type there. `type` is omitted for hardened-only entries.
  `hardener.ReadInventory` / `hardener.DecodeInventory` read versions 1 and 2;
  `ai/candidates.LoadInventory` accepts both.

### Added

- Optional AI helper packages, inert unless explicitly configured. `ai` is a
  provider-agnostic client (`Provider` interface, OpenAI-compatible adapter for
  vLLM / Ollama / LiteLLM / gateways, JSON-schema-validated `CompleteJSON` with
  one retry, log redaction); `ai/anthropic` adds Anthropic API, Amazon Bedrock
  and Google Vertex AI and is linked only into binaries that import it.
  `ai/candidates` deterministically ranks paths from a build file inventory
  against workload logs, so a model can only select existing paths. No existing
  binary imports these packages. See `docs/ai.md`.

### Fixed

- The hardener no longer turns a regular file into a directory when an observed
  path probes beneath it. A probe such as `/var/www/html/index.php/.htaccess`
  (it fails with `ENOTDIR` at runtime, but is still recorded) made the layer
  write `index.php/` as a directory after the real `index.php`, so extracting
  the image replaced the file with an empty directory. Parent directories are
  now only synthesised where the source image has a directory (or nothing);
  paths beneath a regular file or a non-directory symlink are skipped, and
  `--mkdir` / `--touch` beneath one fail the build with a clear error instead
  of overwriting it.

## [0.2.7] - 2026-11-01

### Added

- Sensor `--snapshot-interval` (Helm `sensor.snapshotInterval`, off by default,
  minimum `10s`, requires `--controller-url`): while a container runs, the sensor
  POSTs cumulative interim profile snapshots (`profile_terminal: false`, same
  `container_id` and `profile_start`) so long-running workloads report without
  waiting for a stop. Per-container POSTs are serialised, so the terminal POST
  at stop is always last; first snapshots are jittered across the interval; only
  containers with a start-time-resolved owner are posted. The hack/e2e
  `run-snapshot-e2e.sh` script exercises it on kind.
- `harden build` now records a file inventory: every path in the source image
  with its type, symlink target and whether it was kept in the hardened image.
  Written to `<output>/inventory.json` by default (`--inventory-out <path>` to
  override, `--no-inventory` to disable). Library callers opt in with
  `BuildOptions.RecordInventory` and read `BuildResult.Inventory`; a collection
  failure is reported in `BuildResult.InventoryErr` and does not fail the build.

### Fixed

- The terminal profile POST at container stop was sent with
  `profile_terminal: false` whenever the workload's image reference was known,
  because the snapshot was re-taken after the image reference was attached.
  The terminal flag is now preserved.
- The ELF dependency resolver now resolves symlinks inside the extracted image
  root instead of on the host. An absolute in-image link (for example
  `/usr/lib/libfoo.so.1 -> /usr/lib/libfoo.so.1.2.3`) or a directory link in the
  path (merged-usr `/lib -> /usr/lib`) was followed against the host's `/`, so a
  library's own `DT_NEEDED` entries were read from the wrong file, or skipped
  when the host had no such path. Library lookup, recursion, visited-set keys,
  symlink-target expansion, runtime-companion existence checks and layer
  writing now use a chroot-style resolver (absolute targets re-rooted, `..`
  clamped at the root, 40-hop loop limit). Seeds that are themselves symlinks to
  an ELF binary (for example `python3 -> python3.12`) are followed so their
  dependencies are resolved too, and `$ORIGIN` in `RPATH`/`RUNPATH` is now
  expanded to the in-image directory. A library that is dangling or in a link
  loop is reported as unresolved rather than silently accepted.
- `harden build` no longer writes host staging-directory paths into the
  hardened image layer. When the temporary extraction directory was reached
  through a symlink (macOS `$TMPDIR` under `/var` -> `/private/var`, or any
  symlinked `TMPDIR`/`--work-dir`), the ELF resolver recorded a followed
  library symlink target as a host-absolute path, which produced bogus
  directory entries such as `/private/var/folders/.../tracepod-staging-*/` and
  dropped the real library target. The staging directory is now canonicalised
  once, the resolver computes paths relative to the canonical root, and the
  layer writer fails the build if a manifest path contains the staging directory.

## [0.2.6] - 2026-10-03

### Changed

- Standalone quick start now runs `discovery-probe.sh` as step 0 (mirroring
  the Kubernetes quick-start's probe-first wording and exit codes) before
  enabling NRI; Helm `NOTES.txt`'s opening line no longer claims the sensor
  "deployed successfully" (install only means the DaemonSet was scheduled,
  not that it's running/tracing) — it now states the DaemonSet was installed
  and points at the NRI/readiness checks below it; chart `home:` now points
  to https://tracepod.co.uk instead of the GitHub repo.

### Fixed

- Docs: discovery-probe exit code 2 means the host isn't Linux (it never
  meant missing tooling — missing socat is a warning).

## [0.2.5] - 2026-10-03

### Fixed

- `tracepod` subcommands now accept flags after the workload/profile argument
  (previously ignored, e.g. `tracepod cve-report my-app --findings f.json`);
  subcommands that take no arguments (`profile list`/`get`/`stop`) now reject
  stray arguments instead of silently ignoring flags after them (e.g.
  `tracepod profile list foo --namespace prod` used to drop `--namespace`).

## [0.2.4] - 2026-10-03

### Fixed

- **GitHub Action (`action.yml`) install step downloaded a 404.** It fetched
  `tracepod_${VERSION#v}_linux_${ARCH}.tar.gz`, but goreleaser publishes the
  `harden` binary under `tracepod_harden_${VERSION#v}_linux_${ARCH}.tar.gz`
  (see `.goreleaser.yaml`); every action run failed at install. Also: `latest`
  resolution no longer calls the GitHub API with `jq` (rate-limited on shared
  runner IPs) — it now reads the `/releases/latest` redirect target — and the
  syft install is pinned to `v1.54.0` with checksum verification (was
  `install.sh@main`, consistent with `e2e-al2023.yaml`). The action's usage
  example now pins `uses: tracepod/tracepod@v0.2.4` instead of the
  nonexistent `@v0`. Added an `action (composite: install + harden build)` CI
  job that runs the action from the PR checkout against a committed fixture
  manifest so this can't silently regress.
- `docs/KNOWN-LIMITATIONS.md` §1 (NRI startup race) is clarified: the race
  only affects containers adopted late via NRI `Synchronize`
  (`coverage.adoption_mode: nri-sync`). Containers adopted via the
  `StartContainer` hook (`nri-start`, recorded since v0.2.0/schema v5) have
  the cgroup registered before the workload execs — containerd blocks on the
  hook — so this gap does not apply to them. The previous text described the
  race as unconditional.

## [0.2.3] - 2026-10-03

### Changed

- **Sensor exits non-zero when NRI is unavailable (outside `--cgroup-path`
  mode).** Previously it warned once to stderr and kept running with an empty
  BPF allowlist, so the pod stayed `READY=true` while tracing nothing (see
  `docs/KNOWN-LIMITATIONS.md` §0.6). Now the container exits and the pod goes
  `CrashLoopBackOff`/not Ready instead, recovering on its own once NRI is
  enabled. Manual `--cgroup-path` debugging mode is unaffected — it never
  depended on NRI and keeps the warn-and-continue behavior.
- **`harden build` refuses manifests with zero `direct` (eBPF-observed)
  entries**, exiting `3` before attempting any pull/build, unless
  `--allow-empty` is passed. A build from inference/manual entries alone with
  no direct observations usually means the sensor wasn't active or the
  profiling window captured nothing. The GitHub Action (`action.yml`) does not
  expose `--allow-empty` and will now fail on an empty manifest where it
  previously built with only a "Very Low confidence" warning.
- `README.md`, `helm/tracepod/templates/NOTES.txt`, and
  `docs/KNOWN-LIMITATIONS.md` §0.6 now lead with `hack/discovery-probe.sh` as
  the pre-install check, and document the new exit codes/behavior above.

## [0.2.2] - 2026-09-27

### Added

- **Amazon Linux 2023 kernel-compatibility VM** — `infra/lima/al2023-kernel.yaml`
  provisions a bare AL2023 VM (kernel 6.1, arm64) and `hack/kernel-compat.sh`
  verifies the sensor's BPF programs load and its kprobes attach and fire on
  AL2023's kernel build — EKS's default node OS, which local dev and CI had
  only ever tested against Ubuntu kernels (6.8, 6.17).

### Changed

- **NRI limitation docs corrected** — `KNOWN-LIMITATIONS.md` §0.6 now keys NRI
  availability on containerd version: current EKS AL2023, AKS Ubuntu 24.04 and
  Azure Linux 3.0 images ship containerd 2.x with NRI on; AKS Ubuntu 22.04
  (containerd 1.7) and older images still need the config change.

### Fixed

- **`--cgroup-path` recorded nothing** — the manual debug mode allowlisted the
  cgroup in-kernel but never created a userspace aggregator, so every event was
  dropped (and counted as `untracked_cgroup` loss) before recording or
  `--verbose` printing. It now registers an aggregator before allowlisting,
  mirroring the NRI path; manual profiles are flushed on shutdown, non-terminal
  and with unreported adoption provenance.

## [0.2.1] - 2026-09-27

### Added

- **`imagePullSecrets` chart value** — the sensor DaemonSet can now pull from
  private registries or private mirrors; previously no pull secret could be
  set.

## [0.2.0] - 2026-09-26

### Added

- **Profile schema v5 — adoption provenance and window terminality.** Adds
  `coverage.adoption_mode` (`nri-start` | `nri-sync`) and top-level
  `profile_terminal`, so a consumer can distinguish a *complete* observation
  window from a *truncated* one. This matters because a truncated window yields
  **fewer** file entries, so it is well-formed and reads as cleaner than a
  complete profile rather than obviously broken — any consumer treating "files
  this container did not open" as evidence silently under-reports. It cannot be
  derived from timestamps either: Kubernetes serialises container `StartedAt` at
  whole-second resolution, so a container adopted a few hundred milliseconds
  late is exactly the case a timestamp comparison cannot see. `nri-start` is the
  only start-anchored mode (containerd blocks on the hook); absent values are
  untrusted, so future discovery mechanisms must declare themselves rather than
  inherit trust. Additive; no v4 field semantics changed.

- **Stat tracing + profile schema v4** — optional `--trace-stat` sensor flag
  attaches a `vfs_fstatat` kprobe recording stat-family existence checks as the
  new `s` access mode. Interpreters prove files are required without opening
  them (CPython stats a module's `.py` source and loads only the cached pyc);
  with `--trace-stat` those files enter the profile directly. Schema v4 also
  admits the `inferred-runtime` observation source (the hardener's runtime
  companion rules). Additive enum widening only; no v3 field semantics changed.
- **Runtime companion resolver** — the hardener infers CPython `pyc → py`
  companions and normalizes transient atomic-write pyc names
  (`source=inferred-runtime`, full `inferred_from` audit trail), fixing
  unbootable minimized Python images built from open-only profiles.
- **Sensor NRI Synchronize fix** — workload resolution moved off the NRI hook
  goroutine (containerd's ~2s Synchronize deadline dropped the plugin and the
  sensor crashlooped silently on busy nodes); the stop path waits on the
  in-flight start-time resolve, preserving the OSS-5 no-live-lookup guarantee.
- **`tracepod cve-report`** (OSS-2) — a new free-tier CLI subcommand that renders
  the controller's Lite-served **reachability report**: for every CVE a scanner
  finds, whether the affected package was actually *loaded* during the profiling
  window (`loaded` / `not_loaded` / `indeterminate` / `unmatched`).
  - Leads with the actionable slice: an all-severities summary line plus a
    `High+Critical` cut, with a `--severity` filter to scope the table. `--verbose`
    shows the coverage-score breakdown and attribution evidence; the report's
    known-limitations footer is always printed verbatim.
  - `--findings <file>` uploads a Trivy/Grype JSON scan instead of triggering a
    server-side scan; `--output json` is byte-faithful to the controller payload.
  - A **pure rendering client**: no matching, classification, scoring, or gating
    happens client-side. Renders the server's `capabilities` block verbatim (the
    Pro VEX-export line appears only when the controller reports it unavailable).
  - The report shape is pinned by a committed JSON Schema
    (`contracts/report-schema/reachability-report.v1.json`); CI fails if the schema
    and the CLI's declared supported version diverge.
- **NRI managed-Kubernetes gap documented** — `docs/KNOWN-LIMITATIONS.md` §0.6
  covers the case where a node's containerd ships NRI disabled (the default
  below containerd 2.0, and generally on managed EKS/AKS node pools): the sensor
  warns once to stderr, stays `READY=true` with zero restarts, and traces
  nothing, while the dashboard keeps serving existing sessions — so the system
  reads as healthy while observing nothing. Documents the containerd config fix
  and where it does and does not apply (no fix on managed node groups without a
  custom launch template, or on hardened OSes such as Bottlerocket). A new
  read-only `hack/discovery-probe.sh` preflight script checks NRI reachability,
  BTF, cgroup v2, cgroupfs readability/driver, and inotify limits, and exits
  non-zero with the exact remediation when the sensor would trace nothing.

### Changed

- **`/sys/fs/cgroup` DaemonSet mount narrowed to `readOnly: true`.** The sensor
  only stats cgroup directories and reads `cgroup.procs`; it never writes.
  Removes an unnecessary privilege ask and avoids hardened node OSes that may
  refuse a write-capable cgroupfs mount outright.

### Fixed

- **`--post-unowned-pods-namespace` restores the sandbox profile channel.**
  Sandbox validation pods have no Deployment/StatefulSet owner, so the OSS-5
  owner gate silently skipped their profile POST — every validation reported
  "sandbox profile not received". The new flag (Helm:
  `sensor.postUnownedPodsNamespace`) names exactly one namespace whose unowned
  pods POST under their own pod name; every other namespace keeps the skip so
  cron pods and one-offs don't pollute the workload list.
- **`flushAll` denies cgroups before dropping aggregators.** `flushAll` deleted
  every aggregator and then POSTed each profile serially without denying the
  cgroup first, so for that entire window `handle()` counted every subsequent
  event against the deleted aggregators as `untracked_cgroup` hard loss — every
  profile flushed after the first reported hard loss on every ordinary shutdown
  (rollout, node drain, SIGTERM) that never actually happened. Denying first
  loses nothing recordable; it only stops those events being miscounted as loss.

## [0.1.2] - 2026-06-16

### Added

- **Removal manifest** (OSS-3) — every successful `harden build` now writes
  `removal-manifest.json` into the OCI output directory, alongside the SBOMs and
  travelling through the same handoff channel. It is the machine-readable
  removed-set the controller consumes to emit `component_not_present` removal-VEX
  for the hardened image without ever re-scanning it:
  - Lists every OS package present in the **source** image and **entirely absent**
    from the hardened image (`purl` + version), with the source-image file paths
    that drove each removal. A package with **any** retained file is **omitted** —
    partial retention is not removal. Multi-owner files keep all their owners.
  - **Facts only**: a set-difference, with no reachability, runtime,
    justification, or VEX vocabulary, and **no CVE/findings source** — CVE
    association stays the controller's concern.
  - Derived by scanning the already-extracted, digest-pinned source staging tree
    with `syft` (package→owned-files), then set-differencing against the finalised
    hardened file set. Same source artifact as the build consumed — no re-pull.
  - Emitted **unconditionally** on success (not behind `--sbom` or any flag);
    a missing `syft` is a non-fatal warning. Carries additive `source_platform`
    and `tooling` (hardener + syft versions) audit metadata the consumer ignores.
- `v1.schema.json` (current) under `docs/removal-manifest-schema/`, with a
  README field reference + versioning policy, and a schema-drift guard +
  conformance tests mirroring the profile-schema pattern. The e2e harden flow now
  walks both images and asserts each listed package has zero files in the hardened
  image and at least one in the source.
- **Profile schema v3** with sensor event-loss counters. The sensor now emits
  `schema_version: 3` (integer) and the profile document gains a top-level
  `event_loss` block so a downstream consumer can refuse "not observed ⇒ not
  loaded" claims from a lossy observation window:
  - `event_loss.total` — the consumer gate; any nonzero value means the window
    dropped events and "absence of observation" must not be read as "not loaded"
    for any container in the window.
  - `event_loss.by_stage` — per-stage counts keyed by audited loss point:
    `bpf_reserve_failed` (ring buffer full — the primary buffer-pressure cause,
    counted in-kernel in a per-CPU map), `decode_failed` (malformed record,
    userspace), and `untracked_cgroup` (container start/stop race, userspace). A
    fourth point, the openat path-read fault, is documented in the loss-point
    audit as deliberately out of scope (a load-independent floor that would
    defeat the gate).
  - `event_loss.not_instrumented` — the zero-is-a-claim escape hatch: a drop
    point that could not be counted is named here and omitted from `by_stage`, so
    `total: 0` always means "instrumented everywhere and lost nothing", never
    "didn't count".
  - Counts are **window-level, not per-container** — buffer drops are not
    attributable to one container, so any loss in a window taints every container
    observed in it (conservative direction).
- `v3.schema.json` (current) under `docs/profile-schema/`; `v1`/`v2` retained and
  frozen. Schema-drift guard and conformance tests extended to v3.
- A test-only `--ringbuf-bytes` sensor flag (and `sensor.ringbufBytes` Helm
  value) that shrinks the BPF events ring buffer, used by the new induced-loss
  fixture scenario to drive `event_loss.total > 0` under a real high-churn run.
- `event_loss.tolerated` — a new separately-gated loss category carrying
  `path_read_failed`, the openat `bpf_probe_read_user_str()` fault (the filename
  pointer was unreadable, so the file open went unidentified). It is counted with
  the same loss-proof in-kernel per-CPU mechanism as the hard stages but is
  **excluded from `total`**: it has a load-independent idle floor (0–2 per
  container) that would otherwise defeat the strict-zero gate on hard losses.
  Consumers gate it with their own configurable ceiling (never zero) and must
  surface the count. This supersedes the OSS-4 decision to exclude the fault from
  loss accounting entirely — "`total: 0`, nothing reported" wrongly read as
  "nothing lost" while opens went unidentified.

### Changed

- `schema_version` is now the integer `3` (was `2`). No v2 field semantics
  changed; v3 is v2 plus the additive `event_loss` block. A consumer that ignores
  unknown fields reads a v3 document as a v2 document minus the loss signal.
- **`v3.schema.json` was revised in place (2026-06-11)** to add the
  `event_loss.tolerated` object, and its schema-drift hash regenerated. This is a
  one-time exception to the frozen-schema rule, permitted only because no consumer
  of v3 existed yet; it is not a precedent (see the v3-revision note in
  `docs/profile-schema/README.md`).
- NRI container adoption now registers the userspace aggregator **before**
  allowlisting the cgroup, closing the container-start race that would otherwise
  record spurious `untracked_cgroup` event loss on every clean start.

### Fixed

- **StopContainer generation loss (OSS-5).** The sensor previously resolved a
  container's owning workload (Pod → ReplicaSet → Deployment, three live
  Kubernetes GETs) **at stop time** to decide where to POST its final profile.
  StopContainer fires during pod delete / scale-to-0 / rolling update — exactly
  when the pod and its ReplicaSet are being garbage-collected — so a 404 on that
  lookup silently dropped the entire final generation before it was ever sent
  (no retry, no cache). For a single-generation workload that is the whole
  profile, producing a merged profile silently short of what was observed. The
  owning workload is now resolved **and cached at container start**, when the pod
  and ReplicaSet reliably exist; the stop path POSTs from that cache with no live
  Kubernetes dependency. A best-effort live lookup remains only as a fallback when
  start-time resolution did not complete.
- **In-flight profiles are now flushed on `SIGTERM`/`SIGINT`.** A sensor restart,
  rollout, or node drain previously dropped the accumulated generation of every
  currently-tracked container (the signal handler only closed the ring buffer).
  The sensor now snapshots and POSTs/writes every in-flight container before exit.
  The residual `SIGKILL`-with-no-graceful-stop window is documented in
  `docs/KNOWN-LIMITATIONS.md` §5 and such profiles must be treated as truncated.

## [0.1.1] - 2026-06-10

### Added

- **Profile schema v2** with sensor coverage markers for downstream coverage
  scoring. The sensor now emits `schema_version: 2` (integer) and the profile
  document gains:
  - `coverage.process_start_observed` (R2) — whether the sensor observed the
    container's main process from its first exec (i.e. its eBPF attachment won
    the NRI startup race). Resolves all uncertainty toward `false`. Surfaces the
    long-documented startup race as a machine-detectable signal.
  - `coverage.attach_time` / `coverage.first_exec_time` — the raw signals behind
    the marker.
  - `container_starts` (R3) — start-event records (container ID + timestamp) for
    each container start the sensor witnessed, so a consumer can count restarts.
- Formal JSON Schema files under `docs/profile-schema/` (`v1.schema.json` legacy,
  `v2.schema.json` current) plus `docs/profile-schema/README.md` documenting the
  versioning policy, the R2/R3 field semantics, and legacy-profile guidance.
- NRI `Synchronize` support: containers already running when the sensor starts
  are adopted and profiled, marked `process_start_observed: false` (the
  missed-start case).
- Schema-conformance tests (every assembled profile validates against the
  committed schema) and a schema-drift guard (published schemas are frozen by
  hash; a shape change without a version bump fails CI).
- `hack/record-profile-fixtures.sh` + `make record-fixtures` and a
  `workflow_dispatch` GitHub Actions workflow that re-records
  `testdata/profile-fixtures/` and opens a PR.

### Changed

- `schema_version` changed type from string (`"1"`) to integer (`2`). Consumers
  must treat a string `schema_version` (or its absence) as a legacy v1 profile.

[Unreleased]: https://github.com/tracepod/tracepod/compare/v0.2.23...HEAD
[0.2.23]: https://github.com/tracepod/tracepod/compare/v0.2.22...v0.2.23
[0.2.22]: https://github.com/tracepod/tracepod/compare/v0.2.21...v0.2.22
[0.2.21]: https://github.com/tracepod/tracepod/compare/v0.2.20...v0.2.21
[0.2.20]: https://github.com/tracepod/tracepod/compare/v0.2.19...v0.2.20
[0.2.19]: https://github.com/tracepod/tracepod/compare/v0.2.18...v0.2.19
[0.2.18]: https://github.com/tracepod/tracepod/compare/v0.2.17...v0.2.18
[0.2.17]: https://github.com/tracepod/tracepod/compare/v0.2.16...v0.2.17
[0.2.16]: https://github.com/tracepod/tracepod/compare/v0.2.15...v0.2.16
[0.2.15]: https://github.com/tracepod/tracepod/compare/v0.2.14...v0.2.15
[0.2.14]: https://github.com/tracepod/tracepod/compare/v0.2.13...v0.2.14
[0.2.13]: https://github.com/tracepod/tracepod/compare/v0.2.12...v0.2.13
[0.2.12]: https://github.com/tracepod/tracepod/compare/v0.2.11...v0.2.12
[0.2.11]: https://github.com/tracepod/tracepod/compare/v0.2.10...v0.2.11
[0.2.10]: https://github.com/tracepod/tracepod/compare/v0.2.9...v0.2.10
[0.2.9]: https://github.com/tracepod/tracepod/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/tracepod/tracepod/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/tracepod/tracepod/compare/v0.2.6...v0.2.7
[0.2.6]: https://github.com/tracepod/tracepod/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/tracepod/tracepod/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/tracepod/tracepod/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/tracepod/tracepod/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/tracepod/tracepod/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/tracepod/tracepod/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/tracepod/tracepod/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/tracepod/tracepod/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/tracepod/tracepod/compare/v0.1.0...v0.1.1
