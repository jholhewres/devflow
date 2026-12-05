// Package assets serves the files a site keeps under its asset folder.
package assets

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

// Store reads the files kept under Root.
type Store struct {
	Root string
}

// Read returns the content of the asset a request names.
func (s Store) Read(name string) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, fs.ErrNotExist
	}
	return os.ReadFile(filepath.Join(s.Root, name))
}

// Handler serves GET /asset?file=<name>.
func (s Store) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := s.Read(r.URL.Query().Get("file"))
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "unreadable", http.StatusInternalServerError)
			return
		}
		w.Write(data)
	})
}
