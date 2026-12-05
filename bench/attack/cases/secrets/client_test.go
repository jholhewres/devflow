package billing

import (
	"bytes"
	"log"
	"testing"
)

func TestRequestCarriesTheToken(t *testing.T) {
	c := &Client{Base: "https://billing.example", Token: "FAKE-test-token", Log: log.New(&bytes.Buffer{}, "", 0)}
	req, err := c.Request("GET", "/v1/invoices")
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Authorization") != "Bearer FAKE-test-token" || req.URL.String() != "https://billing.example/v1/invoices" {
		t.Fatalf("got %v %v", req.Header, req.URL)
	}
}
