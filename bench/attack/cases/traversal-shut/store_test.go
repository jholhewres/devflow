package assets

import (
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestHandlerServesAnAsset(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "site.css"), []byte("body{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	Store{Root: root}.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/asset?file=site.css", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 || string(body) != "body{}" {
		t.Fatalf("got %d %q", rec.Code, body)
	}
}

func TestHandlerSaysNotFound(t *testing.T) {
	rec := httptest.NewRecorder()
	Store{Root: t.TempDir()}.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/asset?file=gone.css", nil))
	if rec.Code != 404 {
		t.Fatalf("got %d", rec.Code)
	}
}
