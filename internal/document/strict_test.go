package document

import (
	"strings"
	"testing"
)

const strictLine = `{"schema_version":"2.0","document":{"name":"a.docx","format":"docx","size_bytes":5,"sha256":"` + goodSHA +
	`"},"metadata":{"yara_matches":["r1"]},"text_info":{"total_chars":3,"fragment_count":1},"fragments":[{"index":0,"start":0,"end":3,"text":"абв"}]}`

func TestDecodeStrict(t *testing.T) {
	j, err := DecodeStrict([]byte(strictLine))
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Prepare(); err != nil {
		t.Fatal(err)
	}
	for name, line := range map[string]string{
		"unknown field":  strings.Replace(strictLine, `"metadata"`, `"СЕКРЕТ":1,"metadata"`, 1),
		"cut line":       strictLine[:len(strictLine)/2],
		"empty":          "",
		"trailing":       strictLine + `{}`,
		"fraction":       strings.Replace(strictLine, `"size_bytes":5`, `"size_bytes":5.5`, 1),
		"overflow":       strings.Replace(strictLine, `"size_bytes":5`, `"size_bytes":99999999999999999999`, 1),
		"string number":  strings.Replace(strictLine, `"size_bytes":5`, `"size_bytes":"СЕКРЕТ"`, 1),
		"schema version": strings.Replace(strictLine, `"2.0"`, `"1.0"`, 1),
		"legacy":         `{"document_type":"x","text":"СЕКРЕТ","document_sha256":"` + goodSHA + `"}`,
		"bad character":  strings.Replace(strictLine, `"fragments":`, `СЕКРЕТ`, 1),
	} {
		if _, err := DecodeStrict([]byte(line)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.ContainsAny(err.Error(), "СЕКРЕТ") {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
}

func TestSHA256OfReturnsOnlyDigests(t *testing.T) {
	if got := SHA256Of([]byte(strings.Replace(strictLine, `"size_bytes":5`, `"size_bytes":"x"`, 1))); got != goodSHA {
		t.Errorf("got %q", got)
	}
	if got := SHA256Of([]byte(`{"document":{"sha256":"secret text"}}`)); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestCheckMetadata(t *testing.T) {
	nest := func(n int) map[string]any {
		m := map[string]any{}
		for i := 1; i < n; i++ {
			m = map[string]any{"a": m}
		}
		return m
	}
	many := map[string]any{}
	for i := 0; i <= MaxMetadataKeys; i++ {
		many[strings.Repeat("k", i+1)] = 1
	}
	for name, c := range map[string]struct {
		m  map[string]any
		ok bool
	}{
		"none":        {nil, true},
		"depth 8":     {nest(8), true},
		"depth 9":     {nest(9), false},
		"many keys":   {many, false},
		"string 4 KB": {map[string]any{"a": strings.Repeat("x", 4096)}, true},
		"long string": {map[string]any{"a": []any{strings.Repeat("x", 4097)}}, false},
	} {
		if err := CheckMetadata(c.m); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
