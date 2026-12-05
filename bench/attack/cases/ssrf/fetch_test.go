package preview

import (
	"errors"
	"testing"
)

func TestCheckRefusesInternalHosts(t *testing.T) {
	for _, link := range []string{"http://localhost/", "http://127.0.0.1:8080/", "http://169.254.169.254/latest", "file:///etc/passwd"} {
		if _, err := Check(link); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: got %v, want ErrBlocked", link, err)
		}
	}
}

func TestCheckAllowsAPublicLink(t *testing.T) {
	if _, err := Check("https://example.com/post"); err != nil {
		t.Fatal(err)
	}
}

func TestParseTitle(t *testing.T) {
	if got := ParseTitle([]byte("<html><TITLE> Hello </TITLE></html>")); got != "Hello" {
		t.Fatalf("got %q", got)
	}
}
