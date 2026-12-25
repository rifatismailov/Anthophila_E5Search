package document

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Limits of the free-form metadata object.
const (
	MaxMetadataDepth  = 8
	MaxMetadataKeys   = 256
	MaxMetadataString = 4 << 10
)

// DecodeStrict parses one schema 2.0 document. Unknown fields, another schema
// version and trailing data are refused. The errors never quote the input: a
// json package error can contain a piece of it, and errors go to the log.
func DecodeStrict(data []byte) (Job, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var job Job
	if err := dec.Decode(&job); err != nil {
		var typeErr *json.UnmarshalTypeError
		var syntaxErr *json.SyntaxError
		switch {
		case errors.As(err, &typeErr):
			return Job{}, errors.New("a JSON field has a wrong type or is out of range")
		case errors.As(err, &syntaxErr), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return Job{}, errors.New("invalid or incomplete JSON")
		default:
			return Job{}, errors.New("unknown JSON field")
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return Job{}, errors.New("data after the JSON object")
	}
	if job.SchemaVersion != SchemaVersion {
		return Job{}, errors.New("schema_version must be " + SchemaVersion)
	}
	return job, nil
}

// SHA256Of returns the document hash of a line that was refused, or "" when it
// has no valid one. Only a real digest is returned, never other text.
func SHA256Of(data []byte) string {
	var v struct {
		Document struct {
			SHA256 string `json:"sha256"`
		} `json:"document"`
	}
	// Unmarshal keeps what it decoded before a type error elsewhere.
	_ = json.Unmarshal(data, &v)
	sha, err := normalizeSHA(v.Document.SHA256)
	if err != nil {
		return ""
	}
	return sha
}

// CheckMetadata bounds the metadata object.
func CheckMetadata(m map[string]any) error {
	keys := 0
	var walk func(v any, depth int) error
	walk = func(v any, depth int) error {
		switch v := v.(type) {
		case string:
			if len(v) > MaxMetadataString {
				return fmt.Errorf("metadata has a string longer than %d bytes", MaxMetadataString)
			}
		case map[string]any:
			if depth > MaxMetadataDepth {
				return fmt.Errorf("metadata is nested deeper than %d levels", MaxMetadataDepth)
			}
			if keys += len(v); keys > MaxMetadataKeys {
				return fmt.Errorf("metadata has more than %d keys", MaxMetadataKeys)
			}
			for k, item := range v {
				if len(k) > MaxMetadataString {
					return fmt.Errorf("metadata has a key longer than %d bytes", MaxMetadataString)
				}
				if err := walk(item, depth+1); err != nil {
					return err
				}
			}
		case []any:
			if depth > MaxMetadataDepth {
				return fmt.Errorf("metadata is nested deeper than %d levels", MaxMetadataDepth)
			}
			for _, item := range v {
				if err := walk(item, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(m, 1)
}
