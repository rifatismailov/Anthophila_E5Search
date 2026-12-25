package safefs

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileAttributeTagInfo = 9 // FILE_INFO_BY_HANDLE_CLASS FileAttributeTagInfo
	shareAll             = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
)

func open(path string, access, share, flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|flags, 0)
	if err != nil {
		return windows.InvalidHandle, pathError(path, err)
	}
	return h, nil
}

func pathError(path string, err error) error {
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return fmt.Errorf("%s: %w", path, ErrBusy)
	}
	return &os.PathError{Op: "open", Path: path, Err: err}
}

func (OS) CheckDir(dir string) error {
	h, err := open(dir, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, shareAll, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := check(h, dir, true); err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read ACL of %s: %w", dir, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: %w: no owner", dir, ErrWeakACL)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil { // a missing DACL gives everybody full access
		return fmt.Errorf("%s: %w: no DACL", dir, ErrWeakACL)
	}
	var aces []ace
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &a); err != nil {
			return fmt.Errorf("read ACL of %s: %w", dir, err)
		}
		e := ace{Type: a.Header.AceType, Mask: uint32(a.Mask)}
		if e.Type == windows.ACCESS_ALLOWED_ACE_TYPE { // the other types may keep the SID elsewhere
			e.SID = (*windows.SID)(unsafe.Pointer(&a.SidStart)).String()
		}
		aces = append(aces, e)
	}
	if err := checkACL(owner.String(), aces); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	return nil
}

// Inspect asks for attributes only: such a handle takes no part in sharing, so
// DocScan can append to the file at the same moment.
func (OS) Inspect(path string) error {
	h, err := open(path, windows.FILE_READ_ATTRIBUTES, shareAll, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return check(h, path, false)
}

func (OS) Rename(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(f, t, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return pathError(from, err)
	}
	return nil
}

// Open shares the file for reading only: it fails while a writer still has it
// open, and afterwards nobody can change, rename or delete it until Close.
func (OS) Open(path string) (File, error) {
	h, err := open(path, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, windows.FILE_FLAG_SEQUENTIAL_SCAN)
	if err != nil {
		return nil, err
	}
	if err := check(h, path, false); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &osFile{File: os.NewFile(uintptr(h), path), path: path}, nil
}

// Delete marks the checked file itself; it disappears when the handle closes.
func (f *osFile) Delete() error {
	del := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	return windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, &del, 1)
}

func check(h windows.Handle, path string, dir bool) error {
	var tag struct{ FileAttributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, fileAttributeTagInfo, (*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); err != nil {
		return err
	}
	if tag.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(tag.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	if !dir {
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			return err
		}
		if info.NumberOfLinks != 1 {
			return fmt.Errorf("%s: %w", path, ErrUnsafe)
		}
	}
	final, err := finalPath(h)
	if err != nil {
		return err
	}
	named, err := namedPath(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(final, named) {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	return nil
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", errors.New("final path is too long")
	}
	return stripPrefix(windows.UTF16ToString(buf[:n])), nil
}

// namedPath is the full long path made of the names only: a junction on the way
// is not resolved, so it differs from finalPath.
func namedPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	full := make([]uint16, 32768)
	n, err := windows.GetFullPathName(p, uint32(len(full)), &full[0], nil)
	if err != nil {
		return "", err
	}
	if int(n) >= len(full) {
		return "", errors.New("full path is too long")
	}
	long := make([]uint16, 32768)
	if m, err := windows.GetLongPathName(&full[0], &long[0], uint32(len(long))); err == nil && int(m) < len(long) {
		return stripPrefix(windows.UTF16ToString(long[:m])), nil
	}
	return stripPrefix(windows.UTF16ToString(full[:n])), nil
}

func stripPrefix(s string) string {
	if strings.HasPrefix(s, `\\?\UNC\`) {
		return `\\` + s[8:]
	}
	return strings.TrimPrefix(s, `\\?\`)
}
