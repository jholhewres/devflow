package notes

import (
	"errors"
	"testing"
)

func TestAUserReadsTheirNote(t *testing.T) {
	store := New()
	note := store.Add("ann", "milk")
	got, err := store.Get("ann", note.ID)
	if err != nil || got.Body != "milk" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestAUserDeletesOnlyTheirNote(t *testing.T) {
	store := New()
	note := store.Add("ann", "milk")
	if err := store.Delete("bob", note.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob deleted ann's note: %v", err)
	}
	if err := store.Delete("ann", note.ID); err != nil {
		t.Fatal(err)
	}
}
