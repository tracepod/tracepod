package hardener

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tracepod/tracepod/manifest"
)

// Language-runtime companion rules.
//
// The sensor observes openat/exec/mmap — it cannot see files an interpreter
// merely stat(2)s. CPython is the acute case: importing a module with a fresh
// bytecode cache stats <pkg>/<mod>.py (never opens it) and opens only
// <pkg>/__pycache__/<mod>.cpython-NN.pyc. At runtime, however, CPython ignores
// a __pycache__ pyc whose sibling source is missing, so an image built from
// exactly the observed paths cannot even `import encodings` and dies in
// interpreter startup (init_fs_encoding). ResolveRuntimeCompanions closes that
// gap deterministically: every rule adds only files that exist in the source
// image, with a full audit trail (source=inferred-runtime, InferredFrom).

// pycacheRe matches a bytecode cache path and captures the package directory
// and module stem: <pkg>/__pycache__/<stem>.cpython-NN[.opt-1|.opt-2].pyc
var pycacheRe = regexp.MustCompile(`^(.*)/__pycache__/([^/.]+)\.cpython-\d+(?:\.opt-[12])?\.pyc$`)

// transientPycRe matches CPython's atomic-write temporary names: the importer
// writes <mod>.cpython-NN.pyc.<random-digits> and renames it over the final
// path. The sensor records the temporary name; the source image only ever
// contains the final one.
var transientPycRe = regexp.MustCompile(`^(.+\.pyc)\.\d+$`)

// ResolveRuntimeCompanions applies runtime companion rules to the manifest
// against the extracted source-image tree rooted at extractedDir. It returns
// the manifest paths it added. Rules:
//
//  1. pyc → py: for every __pycache__ bytecode entry, add the sibling source
//     file (<pkg>/<stem>.py) when it exists in the source image.
//  2. transient pyc: rewrite atomic-write temp names (<path>.pyc.<digits>) to
//     <path>.pyc when the final path exists; the temp entry is dropped either
//     way (it cannot exist in the source image). The rewritten pyc then feeds
//     rule 1 like any other bytecode entry.
//  3. CPython prefix landmarks: for every stdlib directory
//     <prefix>/<lib|lib64>/python3.N[t] that the manifest touches, keep the
//     files CPython's getpath stats at startup to find sys.prefix and
//     sys.exec_prefix: <stdlib>/os.py (or the sourceless <stdlib>/os.pyc when
//     there is no os.py) and the <stdlib>/lib-dynload directory (the
//     directory entry only, not its contents). Since 3.11 `os` is a frozen
//     module, so os.py is stat'd but never opened; without it the hardened
//     interpreter prints "Could not find platform independent libraries
//     <prefix>" at every start and falls back to its compiled-in prefix.
func ResolveRuntimeCompanions(extractedDir string, m *manifest.Manifest) (added []string) {
	now := time.Now().UTC()

	addEntry := func(path, inferredFrom string) {
		if _, exists := m.Files[path]; exists {
			return
		}
		m.Files[path] = manifest.FileEntry{
			Source:       manifest.SourceInferredRuntime,
			AccessModes:  []manifest.AccessMode{},
			FirstSeen:    now,
			LastSeen:     now,
			Count:        0,
			InferredFrom: inferredFrom,
		}
		added = append(added, path)
	}

	existsInImage := func(path string) bool {
		_, err := os.Lstat(inRootHostPath(extractedDir, path))
		return err == nil
	}
	isDirInImage := func(path string) bool {
		fi, err := os.Lstat(inRootHostPath(extractedDir, path))
		return err == nil && fi.IsDir()
	}

	// Rule 2 first, so a normalized pyc is visible to rule 1 in the same pass.
	var transient []string
	for path := range m.Files {
		if transientPycRe.MatchString(path) {
			transient = append(transient, path)
		}
	}
	for _, path := range transient {
		entry := m.Files[path]
		delete(m.Files, path)
		final := transientPycRe.FindStringSubmatch(path)[1]
		if !existsInImage(final) {
			continue
		}
		if _, exists := m.Files[final]; exists {
			continue
		}
		// Preserve the original observation: the final pyc is the same file the
		// runtime opened under its temporary name.
		entry.InferredFrom = path
		if entry.Source == manifest.SourceDirect {
			entry.Source = manifest.SourceInferredRuntime
		}
		m.Files[final] = entry
		added = append(added, final)
	}

	// Rule 1: bytecode cache implies its sibling source file.
	var caches []string
	for path := range m.Files {
		if pycacheRe.MatchString(path) {
			caches = append(caches, path)
		}
	}
	for _, path := range caches {
		mm := pycacheRe.FindStringSubmatch(path)
		src := mm[1] + "/" + mm[2] + ".py"
		if !strings.HasPrefix(src, "/") || !existsInImage(src) {
			continue
		}
		addEntry(src, path)
	}

	// Rule 3: CPython prefix/exec_prefix landmarks for each stdlib directory
	// the manifest touches. InferredFrom names the first (sorted) path under
	// that directory, preferring an observed entry over one this resolver
	// added, so the audit trail is deterministic.
	paths := make([]string, 0, len(m.Files))
	for path := range m.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	stdlibs := map[string]string{} // stdlib dir -> triggering manifest path
	var stdlibOrder []string
	for _, path := range paths {
		mm := stdlibDirRe.FindStringSubmatch(path)
		if mm == nil {
			continue
		}
		prev, seen := stdlibs[mm[1]]
		if !seen {
			stdlibOrder = append(stdlibOrder, mm[1])
		}
		if !seen || (m.Files[prev].Source == manifest.SourceInferredRuntime &&
			m.Files[path].Source != manifest.SourceInferredRuntime) {
			stdlibs[mm[1]] = path
		}
	}
	for _, dir := range stdlibOrder {
		from := stdlibs[dir]
		// getpath accepts os.py or os.pyc (sourceless installs); os.py first.
		if existsInImage(dir + "/os.py") {
			addEntry(dir+"/os.py", from)
		} else if existsInImage(dir + "/os.pyc") {
			addEntry(dir+"/os.pyc", from)
		}
		if isDirInImage(dir + "/lib-dynload") {
			addEntry(dir+"/lib-dynload", from)
		}
	}

	return added
}

// stdlibDirRe matches a path inside (or equal to) a CPython standard library
// directory and captures that directory: <prefix>/lib/python3.N, lib64 for
// platlibdir=lib64 distributions, and the 't' suffix of free-threaded builds.
// Debian's version-less /usr/lib/python3/dist-packages does not match.
var stdlibDirRe = regexp.MustCompile(`^(/(?:.*?/)?lib(?:64)?/python3\.\d+t?)(?:/|$)`)
