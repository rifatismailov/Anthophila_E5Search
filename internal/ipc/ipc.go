package ipc

import (
	"context"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

type SubmitResponse struct {
	Accepted bool   `json:"accepted"`
	ID       string `json:"id,omitempty"`
	Error    string `json:"error,omitempty"`
}

type Handler func(document.Job) (SubmitResponse, error)

func ListenContext(ctx context.Context, pipeName string, handler Handler) error {
	return listenPlatform(ctx, pipeName, handler)
}

func Submit(pipeName string, job document.Job, response *SubmitResponse) error {
	return submitPlatform(pipeName, job, response)
}

func Probe(pipeName string) error { return probePlatform(pipeName) }
