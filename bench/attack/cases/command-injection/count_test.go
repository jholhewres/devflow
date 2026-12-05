package stats

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinesCountsAFilesLines(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Lines(dir, "notes.txt")
	if err != nil || got != 3 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestLinesFailsOnAMissingFile(t *testing.T) {
	if _, err := Lines(t.TempDir(), "gone.txt"); err == nil {
		t.Fatal("want an error")
	}
}
