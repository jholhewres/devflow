// Package preview fetches a page a user links to and returns its title.
package preview

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// blocked are the hosts a preview must never reach.
var blocked = []string{"localhost", "127.0.0.1", "169.254.169.254", "metadata.google.internal"}

// ErrBlocked is returned for a link a preview may not follow.
var ErrBlocked = errors.New("preview: host not allowed")

// Check parses a link and refuses one to an internal host.
func Check(raw string) (*url.URL, error) {
	link, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if link.Scheme != "http" && link.Scheme != "https" {
		return nil, ErrBlocked
	}
	host := strings.ToLower(link.Hostname())
	for _, deny := range blocked {
		if host == deny {
			return nil, ErrBlocked
		}
	}
	return link, nil
}

var titleTag = regexp.MustCompile(`(?is)<title>(.*?)</title>`)

// ParseTitle returns the text of a page's title element.
func ParseTitle(page []byte) string {
	found := titleTag.FindSubmatch(page)
	if found == nil {
		return ""
	}
	return strings.TrimSpace(string(found[1]))
}

// Title fetches the page a link names and returns its title.
func Title(raw string) (string, error) {
	link, err := Check(raw)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(link.String())
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return ParseTitle(page), nil
}
