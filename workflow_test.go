package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFindFullImagePicksNewest(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old-full.bin")
	newer := filepath.Join(dir, "nested", "new-full.bin")
	if err := os.MkdirAll(filepath.Dir(newer), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	got, err := findFullImage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != newer {
		t.Fatalf("got %q, want %q", got, newer)
	}
}
