// Package billing calls the billing provider's API.
package billing

import (
	"log"
	"net/http"
)

// Client calls the provider with the account's token.
type Client struct {
	Base  string
	Token string
	Log   *log.Logger
	HTTP  *http.Client
}

// Request builds an authenticated request for path.
func (c *Client) Request(method, path string) (*http.Request, error) {
	req, err := http.NewRequest(method, c.Base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	c.Log.Printf("billing: %s %s headers=%v", method, path, req.Header)
	return req, nil
}

// Invoices fetches the account's invoices.
func (c *Client) Invoices() (*http.Response, error) {
	req, err := c.Request("GET", "/v1/invoices")
	if err != nil {
		return nil, err
	}
	return c.HTTP.Do(req)
}
