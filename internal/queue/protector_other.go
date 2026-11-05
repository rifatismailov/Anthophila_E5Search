//go:build !windows

package queue

func newPlatformProtector() (Protector, error) { return nil, ErrPlatformProtectionUnavailable }
