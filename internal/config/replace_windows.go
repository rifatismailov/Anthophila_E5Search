//go:build windows

package config

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

func replace(from, to string) error {
	f, e := windows.UTF16PtrFromString(from)
	if e != nil {
		return e
	}
	t, e := windows.UTF16PtrFromString(to)
	if e != nil {
		return e
	}
	const replaceExisting = 0x1
	const writeThrough = 0x8
	_, _, callErr := windows.NewLazySystemDLL("kernel32.dll").NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(f)), uintptr(unsafe.Pointer(t)), replaceExisting|writeThrough)
	if callErr != windows.ERROR_SUCCESS {
		return callErr
	}
	return nil
}
