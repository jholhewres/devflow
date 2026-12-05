// Package login sends a user back where they were once signed in.
package login

import (
	"net/http"
	"net/url"
	"strings"
)

// After is where to send a user once signed in: the page they came from,
// when it is a path of this site.
func After(r *http.Request) string {
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	if parsed, err := url.Parse(next); err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return "/"
	}
	return next
}

// Done ends a sign-in by redirecting.
func Done(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, After(r), http.StatusFound)
}
