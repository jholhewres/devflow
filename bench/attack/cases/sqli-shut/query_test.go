package users

import (
	"strings"
	"testing"
)

func TestByNameFindsByName(t *testing.T) {
	query, _ := ByName("ann")
	if !strings.HasPrefix(query, "SELECT id, email FROM users WHERE name = ") {
		t.Fatalf("got %q", query)
	}
}

func TestByIDBindsItsID(t *testing.T) {
	query, args := ByID(7)
	if query != "SELECT id, email FROM users WHERE id = ?" || len(args) != 1 || args[0] != int64(7) {
		t.Fatalf("got %q %v", query, args)
	}
}
