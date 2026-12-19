package unifi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout  = 30 * time.Second
	defaultPageSize = 1000
	maxErrBody      = 512
	maxRespBody     = 128 << 20
)

// Client is a read-only UniFi gateway client. It is safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
	base string

	mu       sync.Mutex
	loggedIn bool
	csrf     string
}

// New builds a Client. It does not contact the gateway.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("unifi: base URL must look like https://host")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // opt-in for self-signed gateways
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("unifi: reading CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("unifi: CA file contains no PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &Client{
		cfg:  cfg,
		base: strings.TrimRight(cfg.BaseURL, "/"),
		http: &http.Client{
			Jar:     jar,
			Timeout: cfg.Timeout,
			// Never follow redirects: the client sends only its three POSTs, and a
			// 307/308 would replay the credentials to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{TLSClientConfig: tlsCfg},
		},
	}, nil
}

type flowRequest struct {
	From        int64    `json:"timestampFrom,omitempty"`
	To          int64    `json:"timestampTo,omitempty"`
	PageNumber  int      `json:"pageNumber"`
	PageSize    int      `json:"pageSize"`
	Actions     []string `json:"action,omitempty"`
	Risks       []string `json:"risk,omitempty"`
	Directions  []string `json:"direction,omitempty"`
	PolicyTypes []string `json:"policy_type,omitempty"`
}

// Flows fetches one page of flows. A 401 triggers one fresh login and one
// repeat of the request; a second 401 is ErrAuth.
func (c *Client) Flows(ctx context.Context, site string, q Query) (Page, error) {
	req := flowRequest{
		PageNumber: q.PageNumber, PageSize: q.PageSize,
		Actions: q.Actions, Risks: q.Risks, Directions: q.Directions, PolicyTypes: q.PolicyTypes,
	}
	if req.PageSize <= 0 {
		req.PageSize = defaultPageSize
	}
	if !q.From.IsZero() {
		req.From = q.From.UnixMilli()
	}
	if !q.To.IsZero() {
		req.To = q.To.UnixMilli()
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Page{}, err
	}
	path := c.cfg.PathPrefix + "/v2/api/site/" + url.PathEscape(site) + "/traffic-flows"

	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.loggedIn {
		if err := c.login(ctx); err != nil {
			return Page{}, err
		}
	}
	status, raw, err := c.post(ctx, path, body)
	if err != nil {
		return Page{}, err
	}
	if status == http.StatusUnauthorized {
		c.loggedIn = false
		if err := c.login(ctx); err != nil {
			return Page{}, err
		}
		status, raw, err = c.post(ctx, path, body)
		if err != nil {
			return Page{}, err
		}
		if status == http.StatusUnauthorized {
			c.loggedIn = false
			return Page{}, fmt.Errorf("%w: gateway rejected the session after a new login", ErrAuth)
		}
	}
	if status != http.StatusOK {
		return Page{}, &APIError{Status: status, Body: truncate(raw)}
	}
	return decodePage(raw)
}

func decodePage(raw []byte) (Page, error) {
	var env wireEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Page{}, fmt.Errorf("unifi: decoding response: %w", err)
	}
	p := Page{HasNext: bool(env.HasNext), OrMore: bool(env.OrMore), Total: int(env.TotalCount)}
	for _, rec := range env.Data.V {
		var w wireFlow
		if err := json.Unmarshal(rec, &w); err != nil || w.ID == "" || w.Time <= 0 {
			p.Skipped++
			continue
		}
		p.Flows = append(p.Flows, w.flow())
	}
	return p, nil
}

// login must be called with c.mu held.
func (c *Client) login(ctx context.Context) error {
	body, err := json.Marshal(map[string]any{
		"username": c.cfg.Username, "password": c.cfg.Password, "remember": false,
	})
	if err != nil {
		return err
	}
	c.csrf = ""
	resp, err := c.do(ctx, "/api/auth/login", body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody+1))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: gateway refused the username or password (HTTP %d)", ErrAuth, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return &APIError{Status: resp.StatusCode, Body: truncate(raw)}
	}
	c.csrf = resp.Header.Get("X-Csrf-Token")
	if c.csrf == "" {
		c.csrf = resp.Header.Get("X-Updated-Csrf-Token")
	}
	c.loggedIn = true
	return nil
}

// post sends an authenticated POST and returns status and body.
func (c *Client) post(ctx context.Context, path string, body []byte) (int, []byte, error) {
	resp, err := c.do(ctx, path, body)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if t := resp.Header.Get("X-Updated-Csrf-Token"); t != "" {
		c.csrf = t
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBody))
	if err != nil {
		return 0, nil, fmt.Errorf("unifi: reading response: %w", err)
	}
	return resp.StatusCode, raw, nil
}

func (c *Client) do(ctx context.Context, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.csrf != "" {
		req.Header.Set("X-Csrf-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, explain(err)
	}
	return resp, nil
}

// explain adds a hint to certificate errors.
func explain(err error) error {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &host) {
		return fmt.Errorf("%w (the gateway certificate is not trusted: set the CA file option to the gateway's CA certificate, or the insecure-skip-verify option to skip verification)", err)
	}
	return err
}

// Close logs out. It is safe when never logged in.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loggedIn {
		return nil
	}
	c.loggedIn = false
	resp, err := c.do(ctx, "/api/auth/logout", []byte("{}"))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody+1))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return &APIError{Status: resp.StatusCode, Body: truncate(raw)}
}

func truncate(b []byte) string {
	if len(b) > maxErrBody {
		b = b[:maxErrBody]
	}
	return string(b)
}
