package unifi

import "net/http"

// Transport returns the round tripper every gateway request goes through.
func (c *Client) Transport() http.RoundTripper { return c.http.Transport }
