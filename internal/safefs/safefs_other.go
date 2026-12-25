//go:build !windows

package safefs

import (
	"fmt"
	"os"
	"syscall"
)

// The service is Windows only; these are the same checks as far as POSIX goes,
// so that the intake can be tested on Linux and macOS.

func (OS) CheckDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s: %w", dir, ErrUnsafe)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: %w", dir, ErrWeakACL)
	}
	return nil
}

func check(st os.FileInfo, path string) error {
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Nlink != 1 {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	return nil
}

func (OS) Inspect(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return check(st, path)
}

func (OS) Rename(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("%s: %w", to, os.ErrExist)
	}
	return os.Rename(from, to)
}

func (o OS) Open(path string) (File, error) {
	if err := o.Inspect(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil {
		err = check(st, path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &osFile{File: f, path: path}, nil
}

func (f *osFile) Delete() error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if now, err := os.Lstat(f.path); err != nil || !os.SameFile(st, now) {
		return fmt.Errorf("%s: %w", f.path, ErrUnsafe)
	}
	return os.Remove(f.path)
}
