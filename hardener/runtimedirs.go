package hardener

import (
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/tracepod/tracepod/manifest"
)

// Runtime and scratch directories: places a program writes into at start
// (pid files, sockets, lock files, temporary and cache files, logs) but does
// not open before it creates something there. A profile therefore often
// lists nothing beneath them, and without the directory itself the program
// fails at start, e.g. nginx with
//
//	open() "/run/nginx.pid" failed (2: No such file or directory)
//	mkdir() "/var/cache/nginx/client_temp" failed (2: No such file or directory)
//
// The hardener keeps these directories whenever the source image has them,
// as empty directories: the directory entry only, with the source's type
// (a symlink such as /var/run -> ../run stays a symlink, and its target is
// kept), mode, owner and modification time. Files beneath them are kept only
// when the profile lists them. See docs/os-identity.md ("Runtime directories").

// runtimeDirs are kept when present in the source image.
var runtimeDirs = []string{
	"/run",
	"/var/run",
	"/tmp",
	"/var/tmp",
	"/var/log",
}

// runtimeDirParents: every direct subdirectory of these (one level, e.g.
// /run/lock, /var/run/postgresql, /var/cache/nginx, /var/lib/nginx,
// /var/log/nginx) is kept as an empty directory when present.
var runtimeDirParents = []string{
	"/run",
	"/var/cache",
	"/var/lib",
	"/var/log",
}

// keepRuntimeDirs adds the source image's runtime directories to m (as
// empty directories) and returns the in-image paths it added, sorted.
// A symlink directly inside a kept runtime directory whose target is under
// /dev (the /var/log/nginx/access.log -> /dev/stdout convention) is kept as
// well: it carries no content and makes the program log to the container's
// output instead of to a file.
func keepRuntimeDirs(m *manifest.Manifest, root string) []string {
	now := time.Now().UTC()
	var added []string
	add := func(p string) {
		if _, ok := m.Files[p]; ok {
			return
		}
		addHardenerEntry(m, p, manifest.IncludedBecauseRuntimeDir, now)
		added = append(added, p)
	}

	var keptDirs []string // real (symlink-free) in-image directories kept
	keepDir := func(p string) {
		info, err := os.Lstat(inRootHostPath(root, p))
		if err != nil {
			return
		}
		switch {
		case info.IsDir():
		case info.Mode()&os.ModeSymlink != 0:
			// Keep the symlink only when it leads to a directory of the
			// source tree; its target is added by symlink expansion.
			if !isDir(root, p) {
				return
			}
		default:
			return
		}
		add(p)
		if real, err := resolveInRoot(root, p, maxSymlinkChain); err == nil {
			keptDirs = append(keptDirs, real)
		}
	}

	for _, d := range runtimeDirs {
		keepDir(d)
	}
	for _, parent := range runtimeDirParents {
		real, err := resolveInRoot(root, parent, maxSymlinkChain)
		if err != nil || !isDir(root, real) {
			continue
		}
		entries, err := os.ReadDir(inRootHostPath(root, real))
		if err != nil {
			continue
		}
		for _, e := range entries {
			keepDir(path.Join(real, e.Name()))
		}
	}

	seen := map[string]struct{}{}
	for _, d := range keptDirs {
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		entries, err := os.ReadDir(inRootHostPath(root, d))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink == 0 {
				continue
			}
			p := path.Join(d, e.Name())
			target, err := os.Readlink(inRootHostPath(root, p))
			if err == nil && strings.HasPrefix(path.Clean(target), "/dev/") {
				add(p)
			}
		}
	}
	sort.Strings(added)
	return added
}
