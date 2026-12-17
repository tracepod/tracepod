//go:build linux

// Command relpath is an e2e fixture for relative-path resolution in the
// sensor. It opens its target files ONLY through relative paths:
//
//   - openat(dirfd, "sub/target-dirfd")            dirfd-relative
//   - chdir(dir); open("target-cwd")               cwd-relative (AT_FDCWD)
//   - chdir(dir); open("../../cwd/target-dotdot")  cwd-relative with ".."
//   - fstatat(dirfd, "sub/target-stat")            dirfd-relative stat (--trace-stat)
//   - chdir(bin); execve("./relpath-rel")          cwd-relative exec
//   - execveat(bindirfd, "relpath-at", 0)          dirfd-relative exec
//   - execveat(openat(bindirfd, "relpath-empty"), "", AT_EMPTY_PATH)
//
// The exec'd binaries are copies of this program, run as "relpath child".
//
// The files are created under a staging directory that is then renamed into
// place, so no absolute path of a target is ever opened. A profile of this
// process must therefore list the targets under Root and must not list any
// of them as "/<relative path>".
//
// Usage: relpath [linger]   (linger: how long to wait before exiting, e.g. 2s)
//
// Internal modes: "child" exits at once; "execveat <name>" and
// "execveat-empty <name>" replace the process through execveat(2).
package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Root is where the targets live once renamed into place.
const Root = "/srv/tp-relpath"

// binaries exec'd by the fixture, all under Root+"/bin".
var binaries = []string{"relpath-rel", "relpath-at", "relpath-empty"}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "child":
			return
		case "execveat", "execveat-empty":
			if len(os.Args) < 3 {
				os.Exit(2)
			}
			err := execveat(os.Args[1] == "execveat-empty", os.Args[2])
			fmt.Fprintf(os.Stderr, "relpath: execveat %s: %v\n", os.Args[2], err)
			os.Exit(1)
		}
	}
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "relpath: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("relpath: done")
	if len(os.Args) > 1 {
		if d, err := time.ParseDuration(os.Args[1]); err == nil {
			time.Sleep(d)
		}
	}
}

func run() error {
	stage := Root + ".staging"
	for _, d := range []string{Root, stage} {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	for _, d := range []string{"/dirfd/sub", "/cwd", "/bin"} {
		if err := os.MkdirAll(stage+d, 0o755); err != nil {
			return err
		}
	}
	for _, f := range []string{"/dirfd/sub/target-dirfd", "/dirfd/sub/target-stat", "/cwd/target-cwd", "/cwd/target-dotdot"} {
		if err := os.WriteFile(stage+f, []byte("relpath\n"), 0o644); err != nil {
			return err
		}
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	for _, b := range binaries {
		if err := os.WriteFile(stage+"/bin/"+b, self, 0o755); err != nil {
			return err
		}
	}
	if err := os.Rename(stage, Root); err != nil {
		return err
	}

	dfd, err := syscall.Open(Root+"/dirfd", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open dirfd: %w", err)
	}
	defer func() { _ = syscall.Close(dfd) }()

	if err := openClose(func() (int, error) {
		return syscall.Openat(dfd, "sub/target-dirfd", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	}); err != nil {
		return fmt.Errorf("openat(dirfd): %w", err)
	}

	var st unix.Stat_t
	if err := unix.Fstatat(dfd, "sub/target-stat", &st, 0); err != nil {
		return fmt.Errorf("fstatat(dirfd): %w", err)
	}

	if err := syscall.Chdir(Root + "/cwd"); err != nil {
		return err
	}
	if err := openClose(func() (int, error) {
		return syscall.Open("target-cwd", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	}); err != nil {
		return fmt.Errorf("open(cwd-relative): %w", err)
	}

	if err := syscall.Chdir(Root + "/dirfd/sub"); err != nil {
		return err
	}
	if err := openClose(func() (int, error) {
		return syscall.Open("../../cwd/target-dotdot", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	}); err != nil {
		return fmt.Errorf("open(cwd-relative ..): %w", err)
	}

	// cwd-relative exec: the child chdirs to bin, then execve("./relpath-rel").
	if err := spawn("./relpath-rel", []string{"relpath-rel", "child"}, Root+"/bin"); err != nil {
		return fmt.Errorf("exec ./relpath-rel: %w", err)
	}
	// dirfd-relative execs: a child of this program calls execveat itself.
	for _, mode := range []struct{ mode, bin string }{
		{"execveat", "relpath-at"},
		{"execveat-empty", "relpath-empty"},
	} {
		if err := spawn("/proc/self/exe", []string{"relpath", mode.mode, mode.bin}, ""); err != nil {
			return fmt.Errorf("%s %s: %w", mode.mode, mode.bin, err)
		}
	}
	return nil
}

// spawn fork-execs argv0 (as named: a relative name is resolved by the
// kernel against dir, which the child changes to first) and waits for it.
func spawn(argv0 string, argv []string, dir string) error {
	pid, err := syscall.ForkExec(argv0, argv, &syscall.ProcAttr{
		Dir:   dir,
		Env:   os.Environ(),
		Files: []uintptr{0, 1, 2},
	})
	if err != nil {
		return err
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return err
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("child exited with %v", ws)
	}
	return nil
}

// execveat replaces this process with Root+"/bin/"+name, run as "child":
// execveat(bindirfd, name, 0), or with emptyPath
// execveat(openat(bindirfd, name), "", AT_EMPTY_PATH). Returns only on error.
func execveat(emptyPath bool, name string) error {
	dfd, err := syscall.Open(Root+"/bin", syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	fd, path, flags := dfd, name, 0
	if emptyPath {
		if fd, err = syscall.Openat(dfd, name, syscall.O_RDONLY, 0); err != nil {
			return err
		}
		path, flags = "", unix.AT_EMPTY_PATH
	}
	pathp, err := unix.BytePtrFromString(path)
	if err != nil {
		return err
	}
	argv := []*byte{mustPtr(name), mustPtr("child"), nil}
	envp := []*byte{nil}
	runtime.LockOSThread()
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(pathp)),
		uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&envp[0])), uintptr(flags), 0)
	return errno
}

func mustPtr(s string) *byte {
	p, err := unix.BytePtrFromString(s)
	if err != nil {
		panic(err)
	}
	return p
}

func openClose(open func() (int, error)) error {
	fd, err := open()
	if err != nil {
		return err
	}
	return syscall.Close(fd)
}
