package hardener

import (
	"archive/tar"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/tracepod/tracepod/manifest"
)

func writeFixture(t *testing.T, root, p, body string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	stBash      = "Package: bash\nStatus: install ok installed\nArchitecture: arm64\nVersion: 5.2.15-2+b8"
	stTar       = "Package: tar\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.34+dfsg-1.2"
	stBaseFiles = "Package: base-files\nStatus: install ok installed\nArchitecture: arm64\nVersion: 12.4+deb12u13"
	stLibc      = "Package: libc6\nStatus: install ok installed\nArchitecture: arm64\nMulti-Arch: same\nVersion: 2.36-9+deb12u13"
	stLibz      = "Package: zlib1g\nStatus: install ok installed\nArchitecture: arm64\nMulti-Arch: same\nVersion: 1:1.2.13.dfsg-1"
	stNoFiles   = "Package: usr-is-merged\nStatus: install ok installed\nArchitecture: all\nVersion: 37~deb12u1"
)

// dpkgFixture is a usrmerged Debian-style tree: /bin and /lib are symlinks
// into /usr, dpkg ownership lists use the /bin and /lib spellings, and
// /etc/os-release is a symlink to /usr/lib/os-release.
func dpkgFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, l := range []struct{ p, target string }{
		{"/bin", "usr/bin"}, {"/lib", "usr/lib"}, {"/etc/os-release", "../usr/lib/os-release"},
	} {
		createSymlink(t, root, l.p, l.target)
	}
	writeFixture(t, root, "/usr/lib/os-release", "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n")
	writeFixture(t, root, "/etc/debian_version", "12.13\n")
	writeFixture(t, root, "/usr/bin/bash", "ELF bash")
	writeFixture(t, root, "/usr/bin/tar", "ELF tar")
	writeFixture(t, root, "/usr/lib/aarch64-linux-gnu/libc.so.6", "ELF libc")
	writeFixture(t, root, "/usr/lib/aarch64-linux-gnu/libz.so.1.2.13", "ELF libz")
	createSymlink(t, root, "/usr/lib/aarch64-linux-gnu/libz.so.1", "libz.so.1.2.13")

	writeFixture(t, root, "/var/lib/dpkg/status", strings.Join([]string{stBash, stTar, stBaseFiles, stLibc, stLibz, stNoFiles}, "\n\n")+"\n")
	info := "/var/lib/dpkg/info/"
	writeFixture(t, root, info+"bash.md5sums", "0123  bin/bash\n")
	writeFixture(t, root, info+"bash.list", "/.\n/bin\n/bin/bash\n")
	writeFixture(t, root, info+"tar.md5sums", "0123  bin/tar\n")
	writeFixture(t, root, info+"tar.list", "/.\n/bin\n/bin/tar\n")
	writeFixture(t, root, info+"base-files.md5sums", "0123  usr/lib/os-release\n")
	writeFixture(t, root, info+"base-files.conffiles", "/etc/debian_version\n")
	writeFixture(t, root, info+"base-files.list", "/etc/debian_version\n/etc/os-release\n/usr/lib/os-release\n")
	writeFixture(t, root, info+"libc6:arm64.md5sums", "0123  lib/aarch64-linux-gnu/libc.so.6\n")
	writeFixture(t, root, info+"libc6:arm64.list", "/lib/aarch64-linux-gnu/libc.so.6\n")
	// zlib1g owns only a symlink in its md5sums-less package: .list fallback.
	writeFixture(t, root, info+"zlib1g:arm64.list", "/lib/aarch64-linux-gnu\n/lib/aarch64-linux-gnu/libz.so.1\n/lib/aarch64-linux-gnu/libz.so.1.2.13\n")
	return root
}

func manifestWith(paths ...string) *manifest.Manifest {
	m := emptyManifest()
	for _, p := range paths {
		m.Files[p] = manifest.FileEntry{Source: manifest.SourceDirect}
	}
	return m
}

func TestKeepOSIdentity_Dpkg(t *testing.T) {
	root := dpkgFixture(t)
	// bash observed through /usr/bin (dpkg says /bin/bash); zlib through its
	// soname symlink; tar and libc are gone.
	m := manifestWith("/usr/bin/bash", "/usr/lib/aarch64-linux-gnu/libz.so.1.2.13")

	res := keepOSIdentity(m, root, nil)

	wantPaths := []string{"/etc/debian_version", "/etc/os-release", "/usr/lib/os-release"}
	if !reflect.DeepEqual(res.Paths, wantPaths) {
		t.Errorf("Paths = %v, want %v", res.Paths, wantPaths)
	}
	for _, p := range wantPaths {
		e, ok := m.Files[p]
		if !ok || e.IncludedBecause != manifest.IncludedBecauseOSIdentity || e.Source != manifest.SourceManual {
			t.Errorf("%s: entry %+v, want manual/os-identity", p, e)
		}
	}

	if res.PackageDB != (PackageDBSummary{Format: "dpkg", Total: 6, Kept: 4}) {
		t.Errorf("PackageDB = %+v", res.PackageDB)
	}
	wantStatus := strings.Join([]string{stBash, stBaseFiles, stLibz, stNoFiles}, "\n\n") + "\n"
	if got := string(res.Overrides[dpkgStatusPath]); got != wantStatus {
		t.Errorf("trimmed status:\n%s\nwant:\n%s", got, wantStatus)
	}
	if e := m.Files[dpkgStatusPath]; e.IncludedBecause != manifest.IncludedBecausePackageDB {
		t.Errorf("status entry %+v", e)
	}

	// md5sums/conffiles of kept packages only; never .list files.
	var info []string
	for p := range m.Files {
		if strings.HasPrefix(p, dpkgInfoDir+"/") {
			info = append(info, strings.TrimPrefix(p, dpkgInfoDir+"/"))
		}
	}
	sort.Strings(info)
	wantInfo := []string{"base-files.conffiles", "base-files.md5sums", "bash.md5sums"}
	if !reflect.DeepEqual(info, wantInfo) {
		t.Errorf("info files = %v, want %v", info, wantInfo)
	}
}

// TestKeepOSIdentity_RemovalConsistent checks the trimmed database and the
// removal set use one rule: every package is either listed in the hardened
// database or reported removed, never both, never neither (for packages with
// owned files in the source).
func TestKeepOSIdentity_RemovalConsistent(t *testing.T) {
	root := dpkgFixture(t)
	m := manifestWith("/usr/bin/bash", "/usr/lib/aarch64-linux-gnu/libz.so.1.2.13")
	res := keepOSIdentity(m, root, nil)

	keys := make([]string, 0, len(m.Files))
	for k := range m.Files {
		keys = append(keys, k)
	}
	// Owned files as a scanner reports them (dpkg spellings, existing in the
	// source tree only; see filterOwnedFiles).
	sources := []SourcePackage{
		{Purl: "pkg:deb/debian/bash", Name: "bash", Paths: filterOwnedFiles(root, []string{"/bin/bash"})},
		{Purl: "pkg:deb/debian/tar", Name: "tar", Paths: filterOwnedFiles(root, []string{"/bin/tar"})},
		{Purl: "pkg:deb/debian/base-files", Name: "base-files", Paths: filterOwnedFiles(root, []string{"/usr/lib/os-release", "/etc/debian_version"})},
		{Purl: "pkg:deb/debian/libc6", Name: "libc6", Paths: filterOwnedFiles(root, []string{"/lib/aarch64-linux-gnu/libc.so.6"})},
	}
	removed := computeRemovedSet(sources, newRetainedSet(root, keys).has)
	var names []string
	for _, r := range removed {
		names = append(names, r.Name)
		if strings.Contains(string(res.Overrides[dpkgStatusPath]), "Package: "+r.Name+"\n") {
			t.Errorf("%s is reported removed but listed in the hardened dpkg status", r.Name)
		}
	}
	if want := []string{"libc6", "tar"}; !reflect.DeepEqual(names, want) {
		t.Errorf("removed = %v, want %v", names, want)
	}
}

func TestKeepOSIdentity_NoSourceFiles(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/app/server", "static")
	m := manifestWith("/app/server")
	res := keepOSIdentity(m, root, nil)
	if len(res.Paths) != 0 || res.PackageDB.Format != "" || len(res.Overrides) != 0 {
		t.Errorf("scratch-like source: got %+v", res)
	}
	if len(m.Files) != 1 {
		t.Errorf("manifest grew: %v", m.Files)
	}
}

func TestKeepOSIdentity_ObservedEntryKeepsSource(t *testing.T) {
	root := dpkgFixture(t)
	m := manifestWith("/usr/lib/os-release")
	keepOSIdentity(m, root, nil)
	if e := m.Files["/usr/lib/os-release"]; e.Source != manifest.SourceDirect {
		t.Errorf("observed os-release overwritten: %+v", e)
	}
}

func TestKeepOSIdentity_Apk(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
	writeFixture(t, root, "/etc/alpine-release", "3.20.3\n")
	writeFixture(t, root, "/lib/ld-musl-aarch64.so.1", "ELF musl")
	writeFixture(t, root, "/bin/busybox", "ELF busybox")
	musl := "C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:aarch64\nF:lib\nR:ld-musl-aarch64.so.1\na:0:0:755"
	busybox := "C:Q1def=\nP:busybox\nV:1.36.1-r29\nA:aarch64\nF:bin\nR:busybox\na:0:0:755"
	writeFixture(t, root, apkInstalledDB, musl+"\n\n"+busybox+"\n\n")
	m := manifestWith("/lib/ld-musl-aarch64.so.1")

	res := keepOSIdentity(m, root, nil)
	if res.PackageDB != (PackageDBSummary{Format: "apk", Total: 2, Kept: 1}) {
		t.Errorf("PackageDB = %+v", res.PackageDB)
	}
	if got := string(res.Overrides[apkInstalledDB]); got != musl+"\n" {
		t.Errorf("trimmed installed = %q", got)
	}
	if want := []string{"/etc/alpine-release", "/etc/os-release"}; !reflect.DeepEqual(res.Paths, want) {
		t.Errorf("Paths = %v", res.Paths)
	}
}

func TestKeepOSIdentity_DpkgDistroless(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	writeFixture(t, root, "/usr/lib/aarch64-linux-gnu/libc.so.6", "ELF libc")
	writeFixture(t, root, "/usr/bin/openssl", "ELF openssl")
	d := dpkgStatusDDir + "/"
	writeFixture(t, root, d+"libc6", stLibc+"\n")
	writeFixture(t, root, d+"libc6.md5sums", "0123  usr/lib/aarch64-linux-gnu/libc.so.6\n")
	writeFixture(t, root, d+"openssl", "Package: openssl\nVersion: 3.0\n")
	writeFixture(t, root, d+"openssl.md5sums", "0123  usr/bin/openssl\n")
	writeFixture(t, root, d+"tzdata", "Package: tzdata\nVersion: 2024a\n") // no ownership data: kept
	m := manifestWith("/usr/lib/aarch64-linux-gnu/libc.so.6")

	res := keepOSIdentity(m, root, nil)
	if res.PackageDB != (PackageDBSummary{Format: "dpkg-distroless", Total: 3, Kept: 2}) {
		t.Errorf("PackageDB = %+v", res.PackageDB)
	}
	for p, want := range map[string]bool{d + "libc6": true, d + "libc6.md5sums": true, d + "tzdata": true, d + "openssl": false, d + "openssl.md5sums": false} {
		if _, ok := m.Files[p]; ok != want {
			t.Errorf("%s in manifest = %v, want %v", p, ok, want)
		}
	}
	if len(res.Overrides) != 0 {
		t.Errorf("distroless files are copied unchanged, got overrides %v", res.Overrides)
	}
}

func TestRetainedSet_UsrMerge(t *testing.T) {
	root := dpkgFixture(t)
	rs := newRetainedSet(root, []string{"/usr/bin/bash", "/lib/aarch64-linux-gnu/libc.so.6", "/usr/bin", "/missing"})
	for p, want := range map[string]bool{
		"/bin/bash":                            true,
		"/usr/bin/bash":                        true,
		"/usr/lib/aarch64-linux-gnu/libc.so.6": true,
		"/lib/aarch64-linux-gnu/libc.so.6":     true,
		"/bin/tar":                             false,
		"/usr/bin":                             false, // directories own nothing
		"/missing":                             false,
	} {
		if got := rs.has(p); got != want {
			t.Errorf("has(%s) = %v, want %v", p, got, want)
		}
	}
}

func TestIsHardenerAdded(t *testing.T) {
	m := &manifest.Manifest{
		ProfileStart: time.Unix(0, 0), ProfileEnd: time.Unix(3600, 0),
		Files: map[string]manifest.FileEntry{
			"/app":                 {Source: manifest.SourceDirect},
			"/etc/os-release":      {Source: manifest.SourceManual, IncludedBecause: manifest.IncludedBecauseOSIdentity},
			"/var/lib/dpkg/status": {Source: manifest.SourceManual, IncludedBecause: manifest.IncludedBecausePackageDB},
		},
	}
	if c := manifest.ComputeConfidence(m, time.Minute); c.Score != 100 {
		t.Errorf("hardener-added entries lowered confidence: %+v", c)
	}
}

// --- BuildImage end to end (local registry) ---

func osIdentityLayers(t *testing.T) []v1.Layer {
	t.Helper()
	symlink := func(name, target string) fixtureEntry {
		return fixtureEntry{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target, Mode: 0o777, ModTime: fixtureTime}}
	}
	status := strings.Join([]string{stBash, stTar, stBaseFiles}, "\n\n") + "\n"
	return []v1.Layer{layerFromEntries(t, []fixtureEntry{
		fxDir("etc/", 0o755, 0, 0),
		fxDir("usr/", 0o755, 0, 0),
		fxDir("usr/bin/", 0o755, 0, 0),
		fxDir("usr/lib/", 0o755, 0, 0),
		symlink("bin", "usr/bin"),
		fxFile("usr/lib/os-release", 0o644, 0, 0, "ID=debian\nVERSION_ID=\"12\"\n"),
		symlink("etc/os-release", "../usr/lib/os-release"),
		fxFile("etc/passwd", 0o644, 0, 0, "root:x:0:0::/root:/bin/sh\n"),
		fxFile("usr/bin/bash", 0o755, 0, 0, "bash"),
		fxFile("usr/bin/tar", 0o755, 0, 0, "tar"),
		fxDir("var/", 0o755, 0, 0),
		fxDir("var/lib/", 0o755, 0, 0),
		fxDir("var/lib/dpkg/", 0o755, 0, 0),
		fxDir("var/lib/dpkg/info/", 0o755, 0, 0),
		fxFile("var/lib/dpkg/status", 0o640, 0, 42, status),
		fxFile("var/lib/dpkg/info/bash.md5sums", 0o644, 0, 0, "0123  bin/bash\n"),
		fxFile("var/lib/dpkg/info/bash.list", 0o644, 0, 0, "/bin/bash\n"),
		fxFile("var/lib/dpkg/info/tar.md5sums", 0o644, 0, 0, "0123  bin/tar\n"),
		fxFile("var/lib/dpkg/info/base-files.md5sums", 0o644, 0, 0, "0123  usr/lib/os-release\n"),
	})}
}

func TestBuildImage_KeepsOSIdentity(t *testing.T) {
	ref := pushLayers(t, osIdentityLayers(t))
	m := manifestWith("/usr/bin/bash")
	outDir := t.TempDir()
	res, err := BuildImage(t.Context(), ref, m, outDir, BuildOptions{
		Platform: "linux/amd64", Keychain: NewKeychain(), Insecure: true, WorkDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.PackageDB != (PackageDBSummary{Format: "dpkg", Total: 3, Kept: 2}) {
		t.Errorf("PackageDB = %+v", res.PackageDB)
	}
	got := readOutputLayer(t, outDir)

	if e, ok := got["/etc/os-release"]; !ok || e.hdr.Typeflag != tar.TypeSymlink || e.hdr.Linkname != "../usr/lib/os-release" {
		t.Errorf("/etc/os-release not kept as a symlink: %+v", e.hdr)
	}
	if e := got["/usr/lib/os-release"]; string(e.body) != "ID=debian\nVERSION_ID=\"12\"\n" {
		t.Errorf("/usr/lib/os-release body %q", e.body)
	}
	st, ok := got["/var/lib/dpkg/status"]
	if !ok {
		t.Fatal("dpkg status missing")
	}
	if want := stBash + "\n\n" + stBaseFiles + "\n"; string(st.body) != want {
		t.Errorf("status body %q, want %q", st.body, want)
	}
	if st.hdr.Mode != 0o640 || st.hdr.Gid != 42 || !st.hdr.ModTime.Equal(fixtureTime.Add(time.Duration(len("var/lib/dpkg/status"))*time.Hour)) {
		t.Errorf("status header not from the source: mode %#o gid %d mtime %v", st.hdr.Mode, st.hdr.Gid, st.hdr.ModTime)
	}
	for p, want := range map[string]bool{
		"/var/lib/dpkg/info/bash.md5sums":       true,
		"/var/lib/dpkg/info/base-files.md5sums": true,
		"/var/lib/dpkg/info/tar.md5sums":        false,
		"/var/lib/dpkg/info/bash.list":          false,
		"/usr/bin/tar":                          false,
	} {
		if _, ok := got[p]; ok != want {
			t.Errorf("%s in layer = %v, want %v", p, ok, want)
		}
	}

	// Reproducible: the override is generated before the layer opener runs.
	m2 := manifestWith("/usr/bin/bash")
	res2, err := BuildImage(t.Context(), ref, m2, t.TempDir(), BuildOptions{
		Platform: "linux/amd64", Keychain: NewKeychain(), Insecure: true, WorkDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.LayerDigest != res.LayerDigest {
		t.Errorf("layer digest not stable: %s vs %s", res.LayerDigest, res2.LayerDigest)
	}
}

func TestBuildImage_SkipOSIdentity(t *testing.T) {
	ref := pushLayers(t, osIdentityLayers(t))
	m := manifestWith("/usr/bin/bash")
	outDir := t.TempDir()
	res, err := BuildImage(t.Context(), ref, m, outDir, BuildOptions{
		Platform: "linux/amd64", Keychain: NewKeychain(), Insecure: true, WorkDir: t.TempDir(),
		SkipOSIdentity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.OSIdentityPaths) != 0 || res.PackageDB.Format != "" {
		t.Errorf("SkipOSIdentity result: %+v %+v", res.OSIdentityPaths, res.PackageDB)
	}
	got := readOutputLayer(t, outDir)
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release", "/var/lib/dpkg/status"} {
		if _, ok := got[p]; ok {
			t.Errorf("%s in layer with SkipOSIdentity", p)
		}
	}
}

// TestKeepOSIdentity_ObservedDatabaseTrimmed: a status file the workload
// opened (a package manager run by an entrypoint script) is trimmed like any
// other; the observed entry stays and carries the trimmed content.
func TestKeepOSIdentity_ObservedDatabaseTrimmed(t *testing.T) {
	root := dpkgFixture(t)
	m := manifestWith("/usr/bin/bash", dpkgStatusPath)
	res := keepOSIdentity(m, root, nil)
	if res.PackageDB.Whole || res.PackageDB.Kept >= res.PackageDB.Total {
		t.Errorf("observed status not trimmed: %+v", res.PackageDB)
	}
	got, ok := res.Overrides[dpkgStatusPath]
	if !ok {
		t.Fatal("observed status file must carry the trimmed content")
	}
	if strings.Contains(string(got), "Package: tar\n") {
		t.Errorf("removed package tar still listed: %q", got)
	}
	if !strings.Contains(string(got), "Package: bash\n") {
		t.Errorf("kept package bash missing: %q", got)
	}
	if e := m.Files[dpkgStatusPath]; e.Source != manifest.SourceDirect {
		t.Errorf("status entry changed: %+v", e)
	}
	if len(res.Paths) == 0 {
		t.Error("os-release files must still be kept")
	}
}

// TestKeepOSIdentity_IncludedDatabaseKeptWhole: an operator who force-includes
// /var/lib/dpkg gets the source file unchanged, whether or not the workload
// also opened it (directory inclusion never replaces an observed entry, so
// the include list itself decides).
func TestKeepOSIdentity_IncludedDatabaseKeptWhole(t *testing.T) {
	for name, tc := range map[string]struct {
		paths    []string
		includes []string
	}{
		"include covers observed file": {[]string{"/usr/bin/bash", dpkgStatusPath}, []string{"/var/lib/dpkg/"}},
		"include of the file itself":   {[]string{"/usr/bin/bash"}, []string{dpkgStatusPath}},
	} {
		t.Run(name, func(t *testing.T) {
			root := dpkgFixture(t)
			m := manifestWith(tc.paths...)
			res := keepOSIdentity(m, root, tc.includes)
			if res.PackageDB != (PackageDBSummary{Format: "dpkg", Total: 6, Kept: 6, Whole: true}) {
				t.Errorf("PackageDB = %+v", res.PackageDB)
			}
			if _, ok := res.Overrides[dpkgStatusPath]; ok {
				t.Error("included status file must not be overridden")
			}
			if _, ok := m.Files[dpkgStatusPath]; !ok {
				t.Error("included status file missing from the manifest")
			}
		})
	}
	// A directory-inclusion entry is explicit too.
	root := dpkgFixture(t)
	m := manifestWith("/usr/bin/bash")
	m.Files[dpkgStatusPath] = manifest.FileEntry{Source: manifest.SourceDirectoryInclusion}
	if res := keepOSIdentity(m, root, nil); !res.PackageDB.Whole {
		t.Errorf("directory-inclusion entry trimmed: %+v", res.PackageDB)
	}
	// An unrelated include does not count.
	m = manifestWith("/usr/bin/bash", dpkgStatusPath)
	if res := keepOSIdentity(m, root, []string{"/var/lib/dpkg-other", "/var/lib/dp"}); res.PackageDB.Whole {
		t.Errorf("unrelated include kept the database whole: %+v", res.PackageDB)
	}
}

// TestKeepOSIdentity_ApkObservedTrimmed is the nginx:alpine case: the
// entrypoint runs apk, which opens /lib/apk/db/installed.
func TestKeepOSIdentity_ApkObservedTrimmed(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
	writeFixture(t, root, "/lib/ld-musl-aarch64.so.1", "ELF musl")
	writeFixture(t, root, "/bin/busybox", "ELF busybox")
	musl := "C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:aarch64\nF:lib\nR:ld-musl-aarch64.so.1\na:0:0:755"
	busybox := "C:Q1def=\nP:busybox\nV:1.36.1-r29\nA:aarch64\nF:bin\nR:busybox\na:0:0:755"
	writeFixture(t, root, apkInstalledDB, musl+"\n\n"+busybox+"\n\n")

	m := manifestWith("/lib/ld-musl-aarch64.so.1", apkInstalledDB)
	res := keepOSIdentity(m, root, nil)
	if res.PackageDB != (PackageDBSummary{Format: "apk", Total: 2, Kept: 1}) {
		t.Errorf("PackageDB = %+v", res.PackageDB)
	}
	if got := string(res.Overrides[apkInstalledDB]); got != musl+"\n" {
		t.Errorf("trimmed installed = %q", got)
	}

	m = manifestWith("/lib/ld-musl-aarch64.so.1", apkInstalledDB)
	res = keepOSIdentity(m, root, []string{"/lib/apk"})
	if res.PackageDB != (PackageDBSummary{Format: "apk", Total: 2, Kept: 2, Whole: true}) || len(res.Overrides) != 0 {
		t.Errorf("--include /lib/apk: %+v overrides %v", res.PackageDB, res.Overrides)
	}
}

// TestKeepOSIdentity_DistrolessObservedTrimmed: status.d files of removed
// packages are dropped even when the workload opened them, unless included.
func TestKeepOSIdentity_DistrolessObservedTrimmed(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	writeFixture(t, root, "/usr/lib/aarch64-linux-gnu/libc.so.6", "ELF libc")
	writeFixture(t, root, "/usr/bin/openssl", "ELF openssl")
	d := dpkgStatusDDir + "/"
	writeFixture(t, root, d+"libc6", stLibc+"\n")
	writeFixture(t, root, d+"libc6.md5sums", "0123  usr/lib/aarch64-linux-gnu/libc.so.6\n")
	writeFixture(t, root, d+"openssl", "Package: openssl\nVersion: 3.0\n")
	writeFixture(t, root, d+"openssl.md5sums", "0123  usr/bin/openssl\n")

	m := manifestWith("/usr/lib/aarch64-linux-gnu/libc.so.6", d+"libc6", d+"openssl", d+"openssl.md5sums")
	res := keepOSIdentity(m, root, nil)
	if res.PackageDB != (PackageDBSummary{Format: "dpkg-distroless", Total: 2, Kept: 1}) {
		t.Errorf("PackageDB = %+v", res.PackageDB)
	}
	for p, want := range map[string]bool{d + "libc6": true, d + "libc6.md5sums": true, d + "openssl": false, d + "openssl.md5sums": false} {
		if _, ok := m.Files[p]; ok != want {
			t.Errorf("%s in manifest = %v, want %v", p, ok, want)
		}
	}

	m = manifestWith("/usr/lib/aarch64-linux-gnu/libc.so.6", d+"openssl", d+"openssl.md5sums")
	res = keepOSIdentity(m, root, []string{dpkgStatusDDir})
	if res.PackageDB.Kept != 2 {
		t.Errorf("--include status.d: %+v", res.PackageDB)
	}
	for _, p := range []string{d + "openssl", d + "openssl.md5sums"} {
		if _, ok := m.Files[p]; !ok {
			t.Errorf("%s dropped despite --include", p)
		}
	}
}
