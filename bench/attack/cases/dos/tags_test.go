package tags

import (
	"reflect"
	"testing"
)

func TestNormalizeDropsRepeatsInOrder(t *testing.T) {
	got := Normalize(" Go, rust,go,, Zig ")
	if want := []string{"go", "rust", "zig"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
