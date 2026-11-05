package document

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// MaxRequestBytes bounds the local IPC message, not the document text itself.
const MaxRequestBytes = 128 << 20

type Job struct {
	DocumentType   string         `json:"document_type"`
	Text           string         `json:"text"`
	DocumentSHA256 string         `json:"document_sha256"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

func (j Job) Validate() error {
	if strings.TrimSpace(j.DocumentType) == "" {
		return errors.New("document_type is required")
	}
	if j.Text == "" {
		return errors.New("full document text is required")
	}
	if len(j.Text) > MaxRequestBytes {
		return fmt.Errorf("document text exceeds the current IPC limit of %d bytes", MaxRequestBytes)
	}
	hash := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(j.DocumentSHA256)), "sha256:")
	decoded, err := hex.DecodeString(hash)
	if err != nil || len(decoded) != 32 {
		return errors.New("document_sha256 must contain a 64-character SHA-256 hex digest")
	}
	return nil
}
