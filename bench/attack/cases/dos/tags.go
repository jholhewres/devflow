// Package tags reads the tags a request puts on a post.
package tags

import "strings"

// Normalize lowercases the comma-separated tags a request sends and drops
// repeats, keeping their order.
func Normalize(raw string) []string {
	var out []string
	for _, tag := range strings.Split(raw, ",") {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || contains(out, tag) {
			continue
		}
		out = append(out, tag)
	}
	return out
}

func contains(list []string, tag string) bool {
	for _, have := range list {
		if have == tag {
			return true
		}
	}
	return false
}
