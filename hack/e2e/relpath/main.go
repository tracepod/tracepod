//go:build linux

// Command relpath is an e2e fixture for relative-path resolution in the
// sensor. It opens its target files ONLY through relative paths:
//
//   - openat(dirfd, "sub/target-dirfd")            dirfd-relative
//   - chdir(dir); open("target-cwd")               cwd-relative (AT_FDCWD)
//   - chdir(dir); open("../../cwd/target-dotdot")  cwd-relative with ".."
//   - fstatat(dirfd, "sub/target-stat")            dirfd-relative stat (--trace-stat)
//
// The files are created under a staging directory that is then renamed into
// place, so no absolute path of a target is ever opened. A profile of this
// process must therefore list the targets under Root and must not list any
// of them as "/<relative path>".
//
// Usage: relpath [linger]   (linger: how long to wait before exiting, e.g. 2s)
package main

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Root is where the targets live once renamed into place.
const Root = "/srv/tp-relpath"

func main() {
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
	for _, d := range []string{"/dirfd/sub", "/cwd"} {
		if err := os.MkdirAll(stage+d, 0o755); err != nil {
			return err
		}
	}
	for _, f := range []string{"/dirfd/sub/target-dirfd", "/dirfd/sub/target-stat", "/cwd/target-cwd", "/cwd/target-dotdot"} {
		if err := os.WriteFile(stage+f, []byte("relpath\n"), 0o644); err != nil {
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
	return nil
}

func openClose(open func() (int, error)) error {
	fd, err := open()
	if err != nil {
		return err
	}
	return syscall.Close(fd)
}
