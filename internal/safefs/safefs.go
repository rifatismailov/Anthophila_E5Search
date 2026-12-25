// Package safefs opens files of a folder written by another program through one
// checked handle. The service runs as LocalSystem, so a junction, symbolic link
// or hard link planted in place of a file must never be read or deleted.
package safefs

import (
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	// ErrUnsafe: a reparse point, a hard link, not a regular file, or the file
	// is not where its path says.
	ErrUnsafe = errors.New("unsafe path")
	// ErrBusy: another program holds the file open.
	ErrBusy = errors.New("file is open in another program")
	// ErrWeakACL: somebody other than SYSTEM and Administrators owns the folder
	// or may read or write it.
	ErrWeakACL = errors.New("folder ACL is weak")
)

// File is an opened, checked file. Delete removes exactly this file.
type File interface {
	io.ReadSeeker
	Size() (int64, error)
	Delete() error
	Close() error
}

// FS is what the intake needs from the file system; tests substitute it.
type FS interface {
	// CheckDir verifies that dir is a real folder only administrators can read
	// and change.
	CheckDir(dir string) error
	List(dir string) ([]string, error)
	// Inspect checks a file without reading it and without getting in the way
	// of a program that is writing to it.
	Inspect(path string) error
	// Rename never replaces an existing target.
	Rename(from, to string) error
	// Open fails with ErrBusy while anybody still has the file open for writing.
	Open(path string) (File, error)
}

// OS is the real file system.
type OS struct{}

func (OS) List(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

type osFile struct {
	*os.File
	path string
}

func (f *osFile) Size() (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// ace is one access control entry, independent of the platform so that the
// decision below is tested everywhere.
type ace struct {
	Type uint8
	Mask uint32
	SID  string
}

const (
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"

	// Rights that let the holder add, replace or remove files, or grant
	// themselves the right to: write/append data, write EA, delete child, write
	// attributes, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
	writeMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

	// FILE_READ_DATA (list a folder) and GENERIC_READ: the files hold the full
	// plain text of documents, so reading them is already a leak.
	readMask = 0x1 | 0x80000000
)

func trusted(sid string) bool { return sid == sidSystem || sid == sidAdmins }

func checkACL(owner string, aces []ace) error {
	if !trusted(owner) {
		return fmt.Errorf("%w: owner is %s", ErrWeakACL, owner)
	}
	for _, a := range aces {
		switch a.Type {
		case 1, 6, 10, 12: // the access-denied types only take rights away
			continue
		case 0:
			if trusted(a.SID) {
				continue
			}
		} // any other type is not understood here, so it is not trusted
		if a.Mask&writeMask != 0 {
			return fmt.Errorf("%w: write access for %s", ErrWeakACL, a.SID)
		}
		if a.Mask&readMask != 0 {
			return fmt.Errorf("%w: read access for %s", ErrWeakACL, a.SID)
		}
	}
	return nil
}
