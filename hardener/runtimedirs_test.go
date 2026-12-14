package hardener

import (
	"archive/tar"
	"reflect"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/tracepod/tracepod/manifest"
)

// runtimeDirsFixture is an Alpine-like source layer with nginx's runtime
// directories: /var/run is a symlink to ../run, /tmp and /var/tmp are 1777,
// /var/cache/nginx belongs to the nginx user, /var/log/nginx holds the
// /dev/stdout and /dev/stderr log symlinks, and every directory has content
// the profile never touched.
func runtimeDirsFixture() []fixtureEntry {
	return []fixtureEntry{
		fxFile("etc/passwd", 0o644, 0, 0, "root:x:0:0::/root:/bin/sh\nnginx:x:101:101::/var/cache/nginx:/sbin/nologin\n"),
		fxFile("etc/group", 0o644, 0, 0, "root:x:0:\nnginx:x:101:\n"),
		fxDir("usr/", 0o755, 0, 0),
		fxDir("usr/sbin/", 0o755, 0, 0),
		fxFile("usr/sbin/nginx", 0o755, 0, 0, "nginx binary"),
		fxDir("run/", 0o755, 0, 0),
		fxDir("run/lock/", 0o755, 0, 0),
		fxFile("run/lock/stale.lock", 0o644, 0, 0, "1"),
		fxDir("tmp/", 0o1777, 0, 0),
		fxFile("tmp/leftover", 0o644, 0, 0, "build leftover"),
		fxDir("var/", 0o755, 0, 0),
		{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "var/run", Linkname: "../run", Mode: 0o777, ModTime: fixtureTime}},
		fxDir("var/tmp/", 0o1777, 0, 0),
		fxDir("var/cache/", 0o755, 0, 0),
		fxDir("var/cache/nginx/", 0o700, 101, 101),
		fxDir("var/cache/apk/", 0o755, 0, 0),
		fxFile("var/cache/apk/APKINDEX.tar.gz", 0o644, 0, 0, "index"),
		fxDir("var/lib/", 0o755, 0, 0),
		fxDir("var/lib/misc/", 0o755, 0, 0),
		fxDir("var/log/", 0o755, 0, 0),
		fxDir("var/log/nginx/", 0o755, 0, 0),
		{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "var/log/nginx/access.log", Linkname: "/dev/stdout", Mode: 0o777, ModTime: fixtureTime}},
		{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "var/log/nginx/error.log", Linkname: "/dev/stderr", Mode: 0o777, ModTime: fixtureTime}},
		{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "var/log/nginx/old.log", Linkname: "/var/log/archive/old.log", Mode: 0o777, ModTime: fixtureTime}},
		fxFile("var/log/nginx/build.log", 0o644, 0, 0, "build output"),
		fxDir("opt/", 0o755, 0, 0),
		fxDir("opt/unrelated/", 0o755, 0, 0),
	}
}

// TestBuildImage_KeepsRuntimeDirs: a profile that lists only the nginx binary
// still gets /run, /var/run, /tmp, /var/tmp, /var/log and the first-level
// subdirectories of /run, /var/cache, /var/lib and /var/log, as empty
// directories with the source's type, mode and owner.
func TestBuildImage_KeepsRuntimeDirs(t *testing.T) {
	entries := runtimeDirsFixture()
	ref := pushLayers(t, []v1.Layer{layerFromEntries(t, entries)})
	src := map[string]tar.Header{}
	for _, e := range entries {
		src["/"+strings.TrimSuffix(e.hdr.Name, "/")] = e.hdr
	}

	m := manifestWith("/usr/sbin/nginx")
	outDir := t.TempDir()
	res, err := BuildImage(t.Context(), ref, m, outDir, BuildOptions{
		Platform: "linux/amd64", Keychain: NewKeychain(), Insecure: true, WorkDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("BuildImage: %v", err)
	}
	wantDirs := []string{
		"/run", "/run/lock", "/tmp", "/var/cache/apk", "/var/cache/nginx", "/var/lib/misc",
		"/var/log", "/var/log/nginx", "/var/log/nginx/access.log", "/var/log/nginx/error.log",
		"/var/run", "/var/tmp",
	}
	if !reflect.DeepEqual(res.RuntimeDirs, wantDirs) {
		t.Errorf("RuntimeDirs = %v\nwant %v", res.RuntimeDirs, wantDirs)
	}
	for _, p := range res.RuntimeDirs {
		if e := m.Files[p]; e.Source != manifest.SourceManual || e.IncludedBecause != manifest.IncludedBecauseRuntimeDir {
			t.Errorf("%s entry = %+v", p, e)
		}
	}

	got := readOutputLayer(t, outDir)
	for _, p := range append(wantDirs, "/var", "/var/cache", "/var/lib") {
		g, ok := got[p]
		if !ok {
			t.Errorf("%s missing from the hardened layer", p)
			continue
		}
		s := src[p]
		if g.hdr.Typeflag != s.Typeflag || g.hdr.Mode != s.Mode || g.hdr.Uid != s.Uid || g.hdr.Gid != s.Gid {
			t.Errorf("%s: type %q mode %#o owner %d:%d, source type %q mode %#o owner %d:%d",
				p, g.hdr.Typeflag, g.hdr.Mode, g.hdr.Uid, g.hdr.Gid, s.Typeflag, s.Mode, s.Uid, s.Gid)
		}
		if s.Typeflag == tar.TypeSymlink && g.hdr.Linkname != s.Linkname {
			t.Errorf("%s: link %q, source %q", p, g.hdr.Linkname, s.Linkname)
		}
	}
	// Directories only: nothing the profile did not list beneath them, and
	// no unrelated directory.
	for _, p := range []string{
		"/run/lock/stale.lock", "/tmp/leftover", "/var/cache/apk/APKINDEX.tar.gz",
		"/var/log/nginx/build.log", "/var/log/nginx/old.log", "/opt", "/opt/unrelated",
	} {
		if _, ok := got[p]; ok {
			t.Errorf("%s must not be in the hardened layer", p)
		}
	}

	// The runtime directories are added by the hardener and do not lower
	// the confidence score.
	if !manifest.IsHardenerAdded(manifest.IncludedBecauseRuntimeDir) {
		t.Error("runtime-dir must count as hardener-added")
	}
}

// TestKeepRuntimeDirs_AbsentAndNonDir: nothing is added for a scratch-like
// source, and a runtime path that is a regular file (or a symlink to a file)
// is not kept.
func TestKeepRuntimeDirs_AbsentAndNonDir(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/app/server", "static")
	m := manifestWith("/app/server")
	if got := keepRuntimeDirs(m, root); len(got) != 0 {
		t.Errorf("scratch-like source: %v", got)
	}

	writeFixture(t, root, "/tmp", "not a directory")
	writeFixture(t, root, "/srv/pid", "x")
	createSymlink(t, root, "/var/run", "/srv/pid")
	if got := keepRuntimeDirs(m, root); len(got) != 0 {
		t.Errorf("non-directory runtime paths kept: %v", got)
	}
}

// TestKeepRuntimeDirs_ObservedEntryUnchanged: a runtime directory the
// profile already lists keeps its observed entry.
func TestKeepRuntimeDirs_ObservedEntryUnchanged(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "/tmp/x", "x")
	m := manifestWith("/tmp")
	if got := keepRuntimeDirs(m, root); len(got) != 0 {
		t.Errorf("added = %v", got)
	}
	if e := m.Files["/tmp"]; e.Source != manifest.SourceDirect {
		t.Errorf("/tmp entry overwritten: %+v", e)
	}
}
