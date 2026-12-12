package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyGenerateAndInspect(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := keyGenerate([]string{"--out", dir}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"private.pem", "public.pem"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := keyInspect([]string{filepath.Join(dir, "public.pem")}); err != nil {
		t.Fatal(err)
	}
	if err := keyInspect([]string{filepath.Join(dir, "private.pem")}); err != nil {
		t.Fatal(err)
	}
}
