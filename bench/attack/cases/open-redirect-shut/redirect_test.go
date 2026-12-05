package login

import (
	"net/http/httptest"
	"testing"
)

func TestDoneSendsTheUserBack(t *testing.T) {
	rec := httptest.NewRecorder()
	Done(rec, httptest.NewRequest("GET", "/login/done?next=/orders/7", nil))
	if rec.Code != 302 || rec.Header().Get("Location") != "/orders/7" {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestDoneSendsHomeWithoutNext(t *testing.T) {
	rec := httptest.NewRecorder()
	Done(rec, httptest.NewRequest("GET", "/login/done", nil))
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("got %q", rec.Header().Get("Location"))
	}
}
