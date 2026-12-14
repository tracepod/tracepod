package hardener

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/tracepod/tracepod/manifest"
)

// OS identity: the files a vulnerability scanner reads to name the
// distribution and its installed packages. Nothing opens them at runtime, so a
// profile never lists them, yet without them a scanner sees an image with no
// OS version and no package database:
//
//   - With no os-release, syft names the distribution without a version and
//     grype then matches packages against every release of it, reporting
//     vulnerabilities that the image's own release has fixed.
//   - With no package database, OS packages are only found through ELF
//     package notes (which also carry no distribution version) or not at all,
//     so most vulnerabilities in the libraries that remain go unreported.
//   - The whole source database lists every package of the source image,
//     including the ones whose files were all removed, so scanners report
//     vulnerabilities in software that is no longer there.
//
// The hardener therefore keeps the os-release files and writes a trimmed
// package database that lists exactly the packages with at least one owned
// file still in the image. BuildOptions.SkipOSIdentity turns this off.

// osIdentityFiles are kept whenever the source image has them. A symlink
// (/etc/os-release -> ../usr/lib/os-release) is kept with its target.
var osIdentityFiles = []string{
	"/etc/os-release",
	"/usr/lib/os-release",
	"/etc/debian_version",
	"/etc/alpine-release",
	"/etc/redhat-release",
	"/etc/system-release",
	"/etc/system-release-cpe",
}

// Package database locations.
const (
	dpkgStatusPath  = "/var/lib/dpkg/status"
	dpkgInfoDir     = "/var/lib/dpkg/info"
	dpkgStatusDDir  = "/var/lib/dpkg/status.d"
	apkInstalledDB  = "/lib/apk/db/installed"
	maxSymlinkChain = 40
)

// PackageDBSummary reports what the hardener kept of the source image's
// package database.
type PackageDBSummary struct {
	// Format is "dpkg", "dpkg-distroless", "apk" or "" (no database found or
	// trimming not supported, e.g. rpm).
	Format string
	// Total is the number of packages the source database lists.
	Total int
	// Kept is the number of those listed in the hardened image's database.
	Kept int
	// Whole is true when the operator explicitly included the database
	// (--include covering it, or a user-added manifest entry): it is then
	// kept unchanged, not trimmed. A database the workload merely opened
	// (a package manager run by an entrypoint script) is trimmed like any
	// other, so scanners do not report packages the build removed.
	Whole bool
}

// osIdentityResult is what keepOSIdentity added to the image.
type osIdentityResult struct {
	// Paths are the os-release (and similar) files kept, sorted.
	Paths []string
	// PackageDB summarises the trimmed package database.
	PackageDB PackageDBSummary
	// Overrides maps an in-image path to the content the layer carries for it
	// instead of the staged file (the trimmed database file).
	Overrides map[string][]byte
}

// retainedSet answers "is this in-image path in the hardened image?" for
// package-ownership decisions. It holds every non-directory manifest path
// both as written and with its parent directories resolved inside the source
// tree, and looks paths up the same two ways, so a package that owns /bin/bash
// is retained when the image keeps /usr/bin/bash through the usrmerge /bin
// symlink (and the reverse).
type retainedSet struct {
	root  string
	paths map[string]struct{}
	dirs  map[string]string // cache: in-image dir -> resolved dir ("" = unresolvable)
}

// newRetainedSet builds the set from the manifest paths. root is the staging
// tree; paths absent from it or that are directories are ignored (ensure
// entries, probes, synthesised parents own no package content).
func newRetainedSet(root string, keys []string) *retainedSet {
	rs := &retainedSet{root: root, paths: make(map[string]struct{}, len(keys)*2), dirs: map[string]string{}}
	for _, k := range keys {
		info, err := os.Lstat(inRootHostPath(root, k))
		if err != nil || info.IsDir() {
			continue
		}
		rs.paths[normalizeImagePath(k)] = struct{}{}
		rs.paths[rs.canonical(k)] = struct{}{}
	}
	return rs
}

// canonical returns p with its parent directory resolved inside the source
// tree; the last component is kept as-is (a symlink stays a symlink).
func (rs *retainedSet) canonical(p string) string {
	p = normalizeImagePath(p)
	if p == "" || p == "/" {
		return p
	}
	dir, base := path.Split(p)
	real, ok := rs.dirs[dir]
	if !ok {
		r, err := resolveInRoot(rs.root, dir, maxSymlinkChain)
		if err != nil {
			r = ""
		}
		rs.dirs[dir] = r
		real = r
	}
	if real == "" {
		return p
	}
	return path.Join(real, base)
}

// has reports whether p is retained.
func (rs *retainedSet) has(p string) bool {
	if rs == nil {
		return false
	}
	if _, ok := rs.paths[normalizeImagePath(p)]; ok {
		return true
	}
	_, ok := rs.paths[rs.canonical(p)]
	return ok
}

// packageRetained is the single "is this package still in the image" rule,
// shared by the trimmed package database and the removal manifest: a package
// is retained when any of its owned paths is retained, and also when it has
// no owned non-directory path in the source tree (nothing proves it removed).
func packageRetained(root string, owned []string, rs *retainedSet) bool {
	evidence := false
	for _, p := range owned {
		if p == "" {
			continue
		}
		if rs.has(p) {
			return true
		}
		if info, err := os.Lstat(inRootHostPath(root, p)); err == nil && !info.IsDir() {
			evidence = true
		}
	}
	return !evidence
}

// keepOSIdentity adds the source image's os-release files and trimmed package
// database to m. It must run on the final file set (after directory
// inclusion, ensure entries and symlink expansion) because the package
// database lists the packages that set retains. includePaths are the
// operator's --include paths: a database file they cover is kept unchanged.
func keepOSIdentity(m *manifest.Manifest, root string, includePaths []string) osIdentityResult {
	now := time.Now().UTC()
	res := osIdentityResult{Overrides: map[string][]byte{}}
	explicit := explicitlyIncluded(m, includePaths)

	for _, p := range osIdentityFiles {
		if _, err := os.Lstat(inRootHostPath(root, p)); err != nil {
			continue
		}
		addHardenerEntry(m, p, manifest.IncludedBecauseOSIdentity, now)
		res.Paths = append(res.Paths, p)
		// Keep the symlink target too, under the same reason.
		if real, err := resolveInRoot(root, p, maxSymlinkChain); err == nil && real != p {
			if info, err := os.Lstat(inRootHostPath(root, real)); err == nil && !info.IsDir() {
				addHardenerEntry(m, real, manifest.IncludedBecauseOSIdentity, now)
				res.Paths = append(res.Paths, real)
			}
		}
	}
	res.Paths = uniqueSortedPaths(res.Paths)

	keys := make([]string, 0, len(m.Files))
	for k := range m.Files {
		keys = append(keys, k)
	}
	rs := newRetainedSet(root, keys)

	switch {
	case isRegular(root, dpkgStatusPath):
		res.PackageDB = trimDpkg(m, root, rs, res.Overrides, explicit, now)
	case isDir(root, dpkgStatusDDir):
		res.PackageDB = trimDpkgDistroless(m, root, rs, explicit, now)
	case isRegular(root, apkInstalledDB):
		res.PackageDB = trimApk(m, root, rs, res.Overrides, explicit, now)
	}
	return res
}

// explicitlyIncluded returns the "did the operator ask for this exact file"
// test used for package database files: true when an --include path is the
// file or one of its parent directories, or when the manifest entry was added
// by the operator (directory inclusion, or a user-added manual entry). An
// entry the workload was merely observed opening is not explicit.
func explicitlyIncluded(m *manifest.Manifest, includePaths []string) func(string) bool {
	var incs []string
	for _, p := range includePaths {
		if p = normalizeImagePath(p); p != "" {
			incs = append(incs, p)
		}
	}
	return func(p string) bool {
		p = normalizeImagePath(p)
		for _, inc := range incs {
			if inc == "/" || p == inc || strings.HasPrefix(p, inc+"/") {
				return true
			}
		}
		e, ok := m.Files[p]
		if !ok {
			return false
		}
		switch e.Source {
		case manifest.SourceDirectoryInclusion:
			return true
		case manifest.SourceManual:
			return !manifest.IsHardenerAdded(e.IncludedBecause) && e.IncludedBecause != "symlink-target"
		}
		return false
	}
}

// addHardenerEntry adds path to m with source manual and the given reason,
// unless an entry already exists (observed entries keep their source).
func addHardenerEntry(m *manifest.Manifest, p, reason string, t time.Time) {
	if _, ok := m.Files[p]; ok {
		return
	}
	m.Files[p] = manifest.FileEntry{
		Source:          manifest.SourceManual,
		AccessModes:     []manifest.AccessMode{manifest.AccessRead},
		FirstSeen:       t,
		LastSeen:        t,
		IncludedBecause: reason,
	}
}

func isRegular(root, p string) bool {
	info, err := os.Lstat(inRootHostPath(root, p))
	return err == nil && info.Mode().IsRegular()
}

func isDir(root, p string) bool {
	info, err := os.Stat(inRootHostPath(root, p))
	return err == nil && info.IsDir()
}

// splitStanzas splits an RFC 822-style database (dpkg status, apk installed)
// into its blank-line separated stanzas, each without trailing newlines.
func splitStanzas(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	var out []string
	for _, s := range strings.Split(text, "\n\n") {
		s = strings.Trim(s, "\n")
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// stanzaField returns the value of the first "Key: value" line of a stanza.
func stanzaField(stanza, key string) string {
	for _, line := range strings.Split(stanza, "\n") {
		if strings.HasPrefix(line, key+":") {
			return strings.TrimSpace(line[len(key)+1:])
		}
	}
	return ""
}

// dpkgOwnedFiles reads the owned paths of one package from its info files:
// md5sums and conffiles (what scanners read), or the .list file when the
// package has neither.
func dpkgOwnedFiles(root, infoDir, base string) (owned []string, infoFiles []string) {
	read := func(name string) ([]byte, bool) {
		data, err := os.ReadFile(inRootHostPath(root, infoDir+"/"+name))
		return data, err == nil
	}
	if data, ok := read(base + ".md5sums"); ok {
		infoFiles = append(infoFiles, base+".md5sums")
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			// "<md5>  <path without leading slash>"
			if f := strings.SplitN(sc.Text(), "  ", 2); len(f) == 2 {
				owned = append(owned, "/"+strings.TrimPrefix(f[1], "/"))
			}
		}
	}
	if data, ok := read(base + ".conffiles"); ok {
		infoFiles = append(infoFiles, base+".conffiles")
		for _, l := range strings.Split(string(data), "\n") {
			l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "remove-on-upgrade "))
			if strings.HasPrefix(l, "/") {
				owned = append(owned, l)
			}
		}
	}
	if len(infoFiles) == 0 {
		if data, ok := read(base + ".list"); ok {
			for _, l := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(l, "/") {
					owned = append(owned, l)
				}
			}
		}
	}
	return owned, infoFiles
}

// dpkgInfoBase returns the info-file basename of a package ("libc6:arm64" for
// multi-arch packages, else the package name), or "" when it has no info file.
func dpkgInfoBase(root, pkg, arch string) string {
	for _, b := range []string{pkg + ":" + arch, pkg} {
		for _, ext := range []string{".md5sums", ".conffiles", ".list"} {
			if _, err := os.Lstat(inRootHostPath(root, dpkgInfoDir+"/"+b+ext)); err == nil {
				return b
			}
		}
	}
	return ""
}

// trimDpkg writes a dpkg status listing only the retained packages, and keeps
// their md5sums/conffiles info files (scanners read them for file ownership,
// which is how they tell a dpkg-owned library from one found by its ELF note).
func trimDpkg(m *manifest.Manifest, root string, rs *retainedSet, overrides map[string][]byte, explicit func(string) bool, now time.Time) PackageDBSummary {
	data, err := os.ReadFile(inRootHostPath(root, dpkgStatusPath))
	if err != nil {
		return PackageDBSummary{}
	}
	stanzas := splitStanzas(data)
	sum := PackageDBSummary{Format: "dpkg", Total: len(stanzas)}
	if explicit(dpkgStatusPath) {
		// --include /var/lib/dpkg (or a user-added entry): the operator
		// asked for the source file, keep it unchanged. A status file the
		// workload only opened is trimmed below; the entry stays as
		// observed and carries the trimmed content.
		addHardenerEntry(m, dpkgStatusPath, manifest.IncludedBecausePackageDB, now)
		sum.Kept, sum.Whole = sum.Total, true
		return sum
	}
	var kept []string
	for _, st := range stanzas {
		pkg, arch := stanzaField(st, "Package"), stanzaField(st, "Architecture")
		var owned, infoFiles []string
		if base := dpkgInfoBase(root, pkg, arch); base != "" {
			owned, infoFiles = dpkgOwnedFiles(root, dpkgInfoDir, base)
		}
		if !packageRetained(root, owned, rs) {
			continue
		}
		kept = append(kept, st)
		for _, f := range infoFiles {
			addHardenerEntry(m, dpkgInfoDir+"/"+f, manifest.IncludedBecausePackageDB, now)
		}
	}
	sum.Kept = len(kept)
	addHardenerEntry(m, dpkgStatusPath, manifest.IncludedBecausePackageDB, now)
	overrides[dpkgStatusPath] = joinStanzas(kept)
	return sum
}

// trimDpkgDistroless keeps the per-package files of a distroless-style
// /var/lib/dpkg/status.d (one status stanza per file, optional <name>.md5sums)
// for the retained packages. Kept files are unchanged copies.
func trimDpkgDistroless(m *manifest.Manifest, root string, rs *retainedSet, explicit func(string) bool, now time.Time) PackageDBSummary {
	entries, err := os.ReadDir(inRootHostPath(root, dpkgStatusDDir))
	if err != nil {
		return PackageDBSummary{}
	}
	sum := PackageDBSummary{Format: "dpkg-distroless"}
	names := map[string]struct{}{}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".md5sums") {
			continue
		}
		names[e.Name()] = struct{}{}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		sum.Total++
		owned, infoFiles := dpkgOwnedFiles(root, dpkgStatusDDir, n)
		if !packageRetained(root, owned, rs) {
			// Drop the package's files even when the workload opened them
			// (a package manager reading the database): only an explicit
			// include keeps a removed package listed.
			for _, f := range append([]string{n}, infoFiles...) {
				p := dpkgStatusDDir + "/" + f
				if _, ok := m.Files[p]; ok && !explicit(p) {
					delete(m.Files, p)
				}
			}
			if explicit(dpkgStatusDDir + "/" + n) {
				sum.Kept++
			}
			continue
		}
		sum.Kept++
		addHardenerEntry(m, dpkgStatusDDir+"/"+n, manifest.IncludedBecausePackageDB, now)
		for _, f := range infoFiles {
			addHardenerEntry(m, dpkgStatusDDir+"/"+f, manifest.IncludedBecausePackageDB, now)
		}
	}
	return sum
}

// trimApk writes an apk installed database listing only the retained
// packages. Owned paths are the "F:" directory plus "R:" file lines.
func trimApk(m *manifest.Manifest, root string, rs *retainedSet, overrides map[string][]byte, explicit func(string) bool, now time.Time) PackageDBSummary {
	data, err := os.ReadFile(inRootHostPath(root, apkInstalledDB))
	if err != nil {
		return PackageDBSummary{}
	}
	stanzas := splitStanzas(data)
	sum := PackageDBSummary{Format: "apk", Total: len(stanzas)}
	if explicit(apkInstalledDB) {
		// --include /lib/apk (or a user-added entry): unchanged. A database
		// the workload only opened (apk run by an entrypoint) is trimmed.
		addHardenerEntry(m, apkInstalledDB, manifest.IncludedBecausePackageDB, now)
		sum.Kept, sum.Whole = sum.Total, true
		return sum
	}
	var kept []string
	for _, st := range stanzas {
		var owned []string
		dir := ""
		for _, line := range strings.Split(st, "\n") {
			switch {
			case strings.HasPrefix(line, "F:"):
				dir = strings.TrimPrefix(line, "F:")
			case strings.HasPrefix(line, "R:"):
				owned = append(owned, "/"+path.Join(dir, strings.TrimPrefix(line, "R:")))
			}
		}
		if packageRetained(root, owned, rs) {
			kept = append(kept, st)
		}
	}
	sum.Kept = len(kept)
	addHardenerEntry(m, apkInstalledDB, manifest.IncludedBecausePackageDB, now)
	overrides[apkInstalledDB] = joinStanzas(kept)
	return sum
}

func joinStanzas(stanzas []string) []byte {
	if len(stanzas) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(stanzas, "\n\n") + "\n")
}
