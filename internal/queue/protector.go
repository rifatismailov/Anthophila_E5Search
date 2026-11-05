package queue

import "errors"

var ErrPlatformProtectionUnavailable = errors.New("queue encryption is available only on Windows using DPAPI")

type Protector interface {
	Protect([]byte) ([]byte, error)
	Unprotect([]byte) ([]byte, error)
}

func NewOSProtector() (Protector, error) {
	return newPlatformProtector()
}
