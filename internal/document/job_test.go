package document

import "testing"

func TestValidate(t *testing.T) {
	base := Job{DocumentType: "Наказ", Text: "повний текст", DocumentSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid job rejected: %v", err)
	}
	base.DocumentSHA256 = "bad"
	if err := base.Validate(); err == nil {
		t.Fatal("invalid SHA-256 accepted")
	}
}
