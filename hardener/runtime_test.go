package hardener

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tracepod/tracepod/manifest"
)

// stageFiles creates the given paths (with parent dirs) under root with
// trivial content, mimicking an extracted source-image tree.
func stageFiles(t *testing.T, root string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		abs := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func directEntry() manifest.FileEntry {
	return manifest.FileEntry{Source: manifest.SourceDirect, Count: 1}
}

func TestResolveRuntimeCompanions_PycAddsSiblingSource(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root,
		"/usr/local/lib/python3.12/encodings/__init__.py",
		"/usr/local/lib/python3.12/encodings/__pycache__/__init__.cpython-312.pyc",
	)

	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/usr/local/lib/python3.12/encodings/__pycache__/__init__.cpython-312.pyc": directEntry(),
	}}

	added := ResolveRuntimeCompanions(root, m)

	want := "/usr/local/lib/python3.12/encodings/__init__.py"
	entry, ok := m.Files[want]
	if !ok {
		t.Fatalf("companion %s not added; added=%v", want, added)
	}
	if entry.Source != manifest.SourceInferredRuntime {
		t.Errorf("source = %q, want %q", entry.Source, manifest.SourceInferredRuntime)
	}
	if entry.InferredFrom != "/usr/local/lib/python3.12/encodings/__pycache__/__init__.cpython-312.pyc" {
		t.Errorf("InferredFrom = %q", entry.InferredFrom)
	}
	if len(added) != 1 || added[0] != want {
		t.Errorf("added = %v, want [%s]", added, want)
	}
}

func TestResolveRuntimeCompanions_OptLevelPyc(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root,
		"/app/lib/mod.py",
		"/app/lib/__pycache__/mod.cpython-311.opt-1.pyc",
	)

	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/app/lib/__pycache__/mod.cpython-311.opt-1.pyc": directEntry(),
	}}

	ResolveRuntimeCompanions(root, m)

	if _, ok := m.Files["/app/lib/mod.py"]; !ok {
		t.Error("opt-1 pyc did not add sibling source")
	}
}

func TestResolveRuntimeCompanions_MissingSourceNotAdded(t *testing.T) {
	root := t.TempDir()
	// pyc exists in the image but the .py source genuinely does not
	// (sourceless distribution) — nothing must be invented.
	stageFiles(t, root, "/app/__pycache__/mod.cpython-312.pyc")

	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/app/__pycache__/mod.cpython-312.pyc": directEntry(),
	}}

	added := ResolveRuntimeCompanions(root, m)

	if len(added) != 0 {
		t.Errorf("added = %v, want none", added)
	}
	if _, ok := m.Files["/app/mod.py"]; ok {
		t.Error("nonexistent source was added to manifest")
	}
}

func TestResolveRuntimeCompanions_TransientPycNormalized(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root,
		"/usr/local/lib/python3.12/contextvars.py",
		"/usr/local/lib/python3.12/__pycache__/contextvars.cpython-312.pyc",
	)

	transient := "/usr/local/lib/python3.12/__pycache__/contextvars.cpython-312.pyc.252129543096560"
	final := "/usr/local/lib/python3.12/__pycache__/contextvars.cpython-312.pyc"

	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		transient: directEntry(),
	}}

	ResolveRuntimeCompanions(root, m)

	if _, ok := m.Files[transient]; ok {
		t.Error("transient pyc entry not removed")
	}
	entry, ok := m.Files[final]
	if !ok {
		t.Fatal("final pyc not added from transient name")
	}
	if entry.Source != manifest.SourceInferredRuntime || entry.InferredFrom != transient {
		t.Errorf("final pyc entry = %+v", entry)
	}
	// The normalized pyc must feed rule 1 in the same pass.
	if _, ok := m.Files["/usr/local/lib/python3.12/contextvars.py"]; !ok {
		t.Error("sibling source of normalized pyc not added")
	}
}

func TestResolveRuntimeCompanions_TransientWithoutFinalDropped(t *testing.T) {
	root := t.TempDir()

	transient := "/app/__pycache__/gone.cpython-312.pyc.99999"
	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		transient: directEntry(),
	}}

	added := ResolveRuntimeCompanions(root, m)

	if len(m.Files) != 0 || len(added) != 0 {
		t.Errorf("files=%v added=%v, want empty", m.Files, added)
	}
}

func TestResolveRuntimeCompanions_ExistingEntryNotOverwritten(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root,
		"/app/mod.py",
		"/app/__pycache__/mod.cpython-312.pyc",
	)

	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/app/__pycache__/mod.cpython-312.pyc": directEntry(),
		"/app/mod.py":                          directEntry(), // already observed directly
	}}

	added := ResolveRuntimeCompanions(root, m)

	if len(added) != 0 {
		t.Errorf("added = %v, want none", added)
	}
	if m.Files["/app/mod.py"].Source != manifest.SourceDirect {
		t.Error("direct observation was downgraded")
	}
}

func TestResolveRuntimeCompanions_NonPythonPathsUntouched(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root, "/etc/nginx/nginx.conf", "/usr/lib/libc.so.6")

	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/etc/nginx/nginx.conf": directEntry(),
		"/usr/lib/libc.so.6":    directEntry(),
	}}

	added := ResolveRuntimeCompanions(root, m)

	if len(added) != 0 || len(m.Files) != 2 {
		t.Errorf("non-Python manifest changed: added=%v files=%d", added, len(m.Files))
	}
}

func stageDirs(t *testing.T, root string, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// CPython's getpath stats <stdlib>/os.py (prefix) and <stdlib>/lib-dynload
// (exec_prefix) at startup. Both must be kept for every stdlib layout and
// version, without pulling in the rest of the directory.
func TestResolveRuntimeCompanions_PythonPrefixLandmarks(t *testing.T) {
	cases := []struct {
		name     string
		stdlib   string
		observed string
	}{
		{"official 3.10", "/usr/local/lib/python3.10", "/usr/local/lib/python3.10/encodings/__init__.py"},
		{"official 3.11", "/usr/local/lib/python3.11", "/usr/local/lib/python3.11/encodings/__init__.py"},
		{"official 3.12", "/usr/local/lib/python3.12", "/usr/local/lib/python3.12/encodings/__init__.py"},
		{"official 3.13", "/usr/local/lib/python3.13", "/usr/local/lib/python3.13/encodings/__init__.py"},
		{"debian 3.11", "/usr/lib/python3.11", "/usr/lib/python3.11/encodings/__pycache__/__init__.cpython-311.pyc"},
		{"debian 3.13", "/usr/lib/python3.13", "/usr/lib/python3.13/encodings/__init__.py"},
		{"lib64 3.12", "/usr/lib64/python3.12", "/usr/lib64/python3.12/encodings/__init__.py"},
		{"free-threaded 3.13t", "/usr/local/lib/python3.13t", "/usr/local/lib/python3.13t/encodings/__init__.py"},
		{"stdlib dir only", "/usr/local/lib/python3.12", "/usr/local/lib/python3.12"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			stageFiles(t, root,
				tc.stdlib+"/os.py",
				tc.stdlib+"/encodings/__init__.py",
				tc.stdlib+"/lib-dynload/_json.so",
				tc.stdlib+"/shutil.py",
			)
			m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
				tc.observed: directEntry(),
			}}

			ResolveRuntimeCompanions(root, m)

			for _, want := range []string{tc.stdlib + "/os.py", tc.stdlib + "/lib-dynload"} {
				e, ok := m.Files[want]
				if !ok {
					t.Fatalf("landmark %s not added; files=%v", want, m.Files)
				}
				if e.Source != manifest.SourceInferredRuntime || e.InferredFrom != tc.observed {
					t.Errorf("%s = %+v, want inferred-runtime from %s", want, e, tc.observed)
				}
			}
			for _, notWant := range []string{tc.stdlib + "/lib-dynload/_json.so", tc.stdlib + "/shutil.py"} {
				if _, ok := m.Files[notWant]; ok {
					t.Errorf("%s added; only the landmarks may be kept", notWant)
				}
			}
		})
	}
}

func TestResolveRuntimeCompanions_PythonSourcelessOsPyc(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root, "/usr/lib/python3.12/os.pyc", "/usr/lib/python3.12/encodings/__init__.pyc")
	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/usr/lib/python3.12/encodings/__init__.pyc": directEntry(),
	}}

	ResolveRuntimeCompanions(root, m)

	if _, ok := m.Files["/usr/lib/python3.12/os.pyc"]; !ok {
		t.Errorf("sourceless os.pyc not added; files=%v", m.Files)
	}
	if _, ok := m.Files["/usr/lib/python3.12/lib-dynload"]; ok {
		t.Error("lib-dynload added although the image has none")
	}
}

func TestResolveRuntimeCompanions_PythonOsPyPreferredOverPyc(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root, "/usr/local/lib/python3.12/os.py", "/usr/local/lib/python3.12/os.pyc")
	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/usr/local/lib/python3.12/encodings": directEntry(),
	}}

	ResolveRuntimeCompanions(root, m)

	if _, ok := m.Files["/usr/local/lib/python3.12/os.py"]; !ok {
		t.Error("os.py not added")
	}
	if _, ok := m.Files["/usr/local/lib/python3.12/os.pyc"]; ok {
		t.Error("os.pyc added although os.py satisfies the landmark")
	}
}

// A virtualenv's lib/python3.N holds only site-packages: nothing to add
// there, while the base interpreter's stdlib still gets its landmarks.
func TestResolveRuntimeCompanions_PythonVenvAndBase(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root,
		"/app/.venv/lib/python3.12/site-packages/yaml/__init__.py",
		"/usr/local/lib/python3.12/os.py",
	)
	stageDirs(t, root, "/usr/local/lib/python3.12/lib-dynload")
	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/app/.venv/lib/python3.12/site-packages/yaml/__init__.py": directEntry(),
		"/usr/local/lib/python3.12/encodings/__init__.py":          directEntry(),
	}}

	added := ResolveRuntimeCompanions(root, m)

	want := map[string]bool{"/usr/local/lib/python3.12/os.py": true, "/usr/local/lib/python3.12/lib-dynload": true}
	if len(added) != len(want) {
		t.Fatalf("added = %v, want %v", added, want)
	}
	for _, p := range added {
		if !want[p] {
			t.Errorf("unexpected addition %s", p)
		}
	}
}

func TestResolveRuntimeCompanions_NoPythonNoLandmarks(t *testing.T) {
	root := t.TempDir()
	stageFiles(t, root, "/usr/lib/python3/dist-packages/apt/__init__.py", "/usr/lib/python3/os.py")
	m := &manifest.Manifest{Files: map[string]manifest.FileEntry{
		"/usr/sbin/nginx": directEntry(),
		"/usr/lib/python3/dist-packages/apt/__init__.py": directEntry(),
	}}

	if added := ResolveRuntimeCompanions(root, m); len(added) != 0 {
		t.Errorf("added = %v, want none", added)
	}
}
