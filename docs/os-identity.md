# OS identity in hardened images

A hardened image keeps only the files the workload used, but a vulnerability
scanner needs two more things to judge it correctly: which distribution release
it is, and which OS packages it contains. Nothing opens those files at runtime,
so a profile never lists them. `harden build` therefore keeps them by default:

| Kept | When present in the source image |
|------|----------------------------------|
| `/etc/os-release` and the file it points to (`/usr/lib/os-release`; the symlink is kept as a symlink) | always |
| `/etc/debian_version`, `/etc/alpine-release`, `/etc/redhat-release`, `/etc/system-release`, `/etc/system-release-cpe` | always |
| A **trimmed** dpkg database: `/var/lib/dpkg/status` listing only the retained packages, plus their `info/<pkg>.md5sums` and `info/<pkg>.conffiles` | Debian, Ubuntu and derivatives |
| The retained packages' files of `/var/lib/dpkg/status.d/` (one stanza file and one `.md5sums` per package, unchanged) | distroless-style Debian images |
| A **trimmed** apk database: `/lib/apk/db/installed` listing only the retained packages | Alpine |

A package is **retained** when at least one file it owns is in the hardened
image, or when the database records no owned file for it (nothing proves it
gone). Ownership comes from the files scanners read: dpkg `md5sums` and
`conffiles` (the `.list` file only when a package has neither), apk `F:`/`R:`
lines. Paths match whether spelled as the package database writes them or
through a symlinked parent directory, so on usrmerged images a package that owns
`/bin/bash` is retained when the image keeps `/usr/bin/bash`. The
[removal manifest](removal-manifest-schema/README.md) uses the same rule, so a
package is either listed in the hardened image's database or reported removed,
never both.

The trimmed database keeps the stanzas of the retained packages byte for byte
and the file's mode, owner and modification time from the source image. Only
its content differs from the source file. `harden build` reports what it kept:

```
OS identity: /etc/debian_version, /etc/os-release, /usr/lib/os-release; dpkg database: 16 of 87 packages
```

The database is trimmed even when the workload opened it. Entrypoint scripts
often run the package manager (the official nginx images run `apk` or
`dpkg-query` to look up a config file), and keeping a database whole just
because it was read reported every vulnerability of every removed package. The
trimmed file is still a valid database: `apk info` or `dpkg-query -W` in the
hardened image lists the retained packages. The same applies to a
distroless-style `status.d`: files of removed packages are left out even if the
workload opened them.

Only an explicit include keeps the database unchanged: an `--include` path that
covers the file (`--include /var/lib/dpkg`, `--include /lib/apk`,
`--include /var/lib/dpkg/status.d`), or an entry the operator added to the
manifest by hand. The summary then says `kept whole`.

Measured on images profiled with the sensor while serving requests (grype
0.121.2, same database for every scan, linux/arm64). The reference is the source
image's scan restricted to the packages the hardened image's own package
manager lists:

| Image | Source | Before (DB kept whole because observed) | After (trimmed) | Reference |
|-------|-------:|----------------------------------------:|----------------:|----------:|
| nginx:1.27-alpine (apk opened by the entrypoint) | 286 | 286 | **106** (13 of 68 packages) | 106 |
| nginx:1.27 (Debian 12; `dpkg-query` opened the status file) | 805 | 831 | **161** (19 of 149 packages) | 161 |

The trimmed results match that reference exactly: scanners report the
vulnerabilities of the listed packages and nothing else (no removed package,
no second match through ELF package notes). Which packages are retained follows
the rule above. (The "before" Debian image reported more than its source because it
listed all 149 packages and scanners also matched the remaining binaries by
their ELF notes.)

These entries are recorded in the manifest as `source: "manual"` with
`included_because: "os-identity"` or `"package-db"`, and do not lower the
[confidence score](CONFIDENCE.md).

## Runtime directories

Programs create files at start in directories they do not open beforehand: pid
files, sockets, lock files, temporary files, cache files and logs. A profile
then lists nothing beneath those directories, and without the directories the
program fails at start (`open() "/run/nginx.pid" failed`,
`mkdir() "/var/cache/nginx/client_temp" failed`). `harden build` therefore
always keeps these directories when the source image has them:

| Kept as an empty directory | Examples |
|----------------------------|----------|
| `/run`, `/var/run`, `/tmp`, `/var/tmp`, `/var/log` | |
| every direct subdirectory of `/run`, `/var/cache`, `/var/lib` and `/var/log` | `/run/lock`, `/var/run/postgresql`, `/var/cache/nginx`, `/var/lib/nginx`, `/var/log/nginx` |
| a symlink directly inside one of the kept directories whose target is under `/dev` | `/var/log/nginx/access.log -> /dev/stdout` |

Only the directory entry is kept, with the source's type, mode, owner and
modification time: `/tmp` stays `1777`, `/var/cache/nginx` keeps its owner, and
a symlink such as `/var/run -> ../run` stays a symlink (its target is kept too).
Files beneath these directories are kept only when the profile lists them. The
`/dev` symlinks carry no content; keeping them means the program still logs to
the container's output instead of to a file in the image. Subdirectories are
kept whether or not anything else under `/var/cache` or `/var/lib` is kept:
nginx needs `/var/cache/nginx` even when the profile lists nothing else under
`/var/cache`.

`harden build` prints the list (`Runtime dirs: ...`), and
`BuildResult.RuntimeDirs` returns it. These entries are recorded as
`source: "manual"` with `included_because: "runtime-dir"` and do not lower the
[confidence score](CONFIDENCE.md). They are not affected by
`--no-os-identity`.

## Opting out

`harden build --no-os-identity` (`hardener.BuildOptions{SkipOSIdentity: true}`)
leaves all of the above out. Do this only if you scan the hardened image some
other way (for example against the source image's SBOM): without these files
scanners report the wrong vulnerabilities, as measured below.

## Why a trimmed database

Three options were measured with the scanners most users run (syft 1.45.1 and
grype 0.121.2, the same vulnerability database for every run), on images built
from the same profile:

- **nothing** (the hardener's behaviour before this change),
- **os-release only**,
- **whole database**: the source image's package database copied unchanged,
- **trimmed database** (what the hardener now writes).

The reference is a scan of the source image, restricted to the packages that
still have a file in the hardened image (packages the build removed cannot be
vulnerable in it). "False" counts findings the reference does not have, "missed"
counts reference findings the scan did not report. A finding is one
vulnerability on one package. "Image" is
`grype <hardened image>`; "SBOM" is `syft <hardened image> -o cyclonedx-json`
then `grype sbom:<file>`, which is how a published SBOM is usually scanned.

### debian:12-slim (bash, coreutils): reference 38 findings

| Option | Distro seen | Image: found / false / missed | SBOM: found / false / missed |
|--------|-------------|-------------------------------|------------------------------|
| nothing | none | 0 / 0 / 38 | 0 / 0 / 38 |
| os-release only | debian 12 | 0 / 0 / 38 | 0 / 0 / 38 |
| whole database | debian 12 | 237 / 163 / 0 | 237 / 163 / 0 |
| **trimmed database** | debian 12 | **38 / 0 / 0** | **38 / 0 / 0** |

### python:3.12-slim (interpreter and standard library): reference 73 findings

| Option | Distro seen | Image: found / false / missed | SBOM: found / false / missed |
|--------|-------------|-------------------------------|------------------------------|
| nothing | none (SBOM: "Debian", no release) | 19 / 0 / 54 | 37 / 14 / 50 |
| os-release only | debian 13 | 26 / 0 / 47 | 37 / 14 / 50 |
| whole database | debian 13 | 232 / 65 / 0 | 232 / 65 / 0 |
| **trimmed database** | debian 13 | **73 / 0 / 0** | **73 / 0 / 0** |

### postgres:16 (server, client, entrypoint): reference 131 findings (image), 192 (SBOM)

| Option | Distro seen | Image: found / false / missed | SBOM: found / false / missed |
|--------|-------------|-------------------------------|------------------------------|
| nothing | none (SBOM: "Debian", no release) | 7 / 5 / 123 | 113 / 35 / 107 |
| os-release only | debian 13 | 26 / 4 / 96 | 112 / 34 / 107 |
| whole database | debian 13 | 372 / 100 / 0 | 433 / 100 / 0 |
| **trimmed database** | debian 13 | **131 / 0 / 0** | **192 / 0 / 0** |

The SBOM reference is larger because the SBOM scan also matches the Go standard
library of `gosu` (60 findings), in the source and the hardened image alike.

What the numbers show:

- **Nothing**: Debian 12 binaries carry no ELF package note, so the scan finds
  no OS package at all. Debian 13 binaries do, but the note names the
  distribution without a release, so an SBOM scan matches those packages
  against every Debian release (51 of the python image's SBOM findings and 143
  of postgres's were looked up in other releases' data, e.g. CVE-2022-4899 on
  `libzstd` from `debian:11`).
- **os-release only** fixes the distribution name of a direct image scan but
  not the SBOM: each ELF-note package carries its own `distro=Debian` qualifier
  without a release, and grype uses it. Most libraries are still missed.
- **Whole database** finds everything, but also every vulnerability of the
  packages the build removed (tar, apt, perl, login, ...): 27-69% of its
  findings are false, and that is a lower bound (a finding on a removed binary
  package that shares its source package with a kept one, such as `libc-bin`
  and `libc6`, is not counted as false here).
- **Trimmed database** matches the reference exactly on all three images. The
  `md5sums` files matter: with the status file alone, scanners do not know
  which files the dpkg packages own, so they report the ELF-note packages a
  second time, again without a release (same 51 wrong-release matches).

### Size

| Image | os-release | whole `/var/lib/dpkg` | trimmed database |
|-------|-----------:|----------------------:|-----------------:|
| debian:12-slim | 267 B | 2.7 MB | 53 KB (7 of 88 packages) |
| python:3.12-slim | 286 B | 3.0 MB | 43 KB (16 of 87 packages) |
| postgres:16 | 286 B | 4.4 MB | 324 KB (48 of 145 packages) |

## Limitations

- **rpm** (RHEL, UBI, Fedora, Amazon Linux, SUSE): the rpm database is a
  binary SQLite or Berkeley DB file that the hardener does not rewrite. Only the
  os-release files are kept; scanners then see the release but only the
  packages they can identify from the remaining files. Copying the whole rpm
  database would report every removed package, the "whole database" row above.
- A retained package keeps all its stanza, including the vulnerabilities of
  files of that package the build removed: a package is either in the image or
  not, and scanners judge packages, not files.
- Language packages (Python, Node, Java, Go modules) are identified from their
  own metadata files and binaries, not from the OS database; this change does
  not affect them.
