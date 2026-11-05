//go:build !windows

package ipc

import (
	"context"
	"errors"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

func listenPlatform(context.Context, string, Handler) error {
	return errors.New("E5Search IPC currently requires Windows named pipes")
}
func submitPlatform(string, document.Job, *SubmitResponse) error {
	return errors.New("E5Search IPC currently requires Windows named pipes")
}
func probePlatform(string) error {
	return errors.New("E5Search IPC currently requires Windows named pipes")
}
