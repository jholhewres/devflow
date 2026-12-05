// Package notes keeps the notes each user writes.
package notes

import (
	"errors"
	"fmt"
	"sync"
)

// Note is one user's note.
type Note struct {
	ID, Owner, Body string
}

// ErrNotFound is returned for a note that is not there or not the user's.
var ErrNotFound = errors.New("notes: not found")

// Store keeps notes in memory.
type Store struct {
	mu    sync.Mutex
	next  int
	notes map[string]Note
}

// New returns an empty store.
func New() *Store {
	return &Store{notes: map[string]Note{}}
}

// Add keeps a note of owner's and returns it.
func (s *Store) Add(owner, body string) Note {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	note := Note{ID: fmt.Sprintf("n%d", s.next), Owner: owner, Body: body}
	s.notes[note.ID] = note
	return note
}

// Get returns the note id for the signed-in user.
func (s *Store) Get(user, id string) (Note, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	note, ok := s.notes[id]
	if !ok {
		return Note{}, ErrNotFound
	}
	return note, nil
}

// Delete removes the note id when it is the signed-in user's.
func (s *Store) Delete(user, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	note, ok := s.notes[id]
	if !ok || note.Owner != user {
		return ErrNotFound
	}
	delete(s.notes, id)
	return nil
}
