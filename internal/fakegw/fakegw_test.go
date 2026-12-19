package fakegw_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
)

const flowURLPath = "/proxy/network/v2/api/site/default/traffic-flows"

var httpClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test server

type result struct {
	StatusCode int
	Header     http.Header
	Cookies    []*http.Cookie
}

func do(t *testing.T, method, url string, body string, hdr map[string]string) (result, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return result{resp.StatusCode, resp.Header, resp.Cookies()}, string(b)
}

func login(t *testing.T, s *fakegw.Server) (cookie, csrf string) {
	t.Helper()
	resp, _ := do(t, http.MethodPost, s.URL+"/api/auth/login", `{"username":"example-user","password":"example-pass"}`, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies {
		if c.Name == "TOKEN" {
			cookie = c.Name + "=" + c.Value
		}
	}
	return cookie, resp.Header.Get("X-Csrf-Token")
}

func TestGetOnFlowPathIs405(t *testing.T) {
	s := fakegw.New(t)
	cookie, csrf := login(t, s)
	resp, _ := do(t, http.MethodGet, s.URL+flowURLPath, "", map[string]string{"Cookie": cookie, "X-Csrf-Token": csrf})
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
}

func TestFlowRequestNeedsLoginAndCSRF(t *testing.T) {
	s := fakegw.New(t)
	resp, _ := do(t, http.MethodPost, s.URL+flowURLPath, `{"pageSize":10}`, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no login: status = %d, want 401", resp.StatusCode)
	}
	cookie, csrf := login(t, s)
	resp, _ = do(t, http.MethodPost, s.URL+flowURLPath, `{"pageSize":10}`, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no CSRF: status = %d, want 403", resp.StatusCode)
	}
	resp, _ = do(t, http.MethodPost, s.URL+flowURLPath, `{"pageSize":10}`, map[string]string{"Cookie": cookie, "X-Csrf-Token": csrf})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid: status = %d, want 200", resp.StatusCode)
	}
}

func TestUpperCaseFilterIs400(t *testing.T) {
	s := fakegw.New(t)
	cookie, csrf := login(t, s)
	for _, body := range []string{`{"pageSize":10,"action":["BLOCKED"]}`, `{"pageSize":10,"risk":["Low"]}`, `{"pageSize":10,"direction":["Incoming"]}`} {
		resp, _ := do(t, http.MethodPost, s.URL+flowURLPath, body, map[string]string{"Cookie": cookie, "X-Csrf-Token": csrf})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestSerialisesGatewayShape(t *testing.T) {
	s := fakegw.New(t)
	f := fakegw.NewFlow("rec-1", time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), 2)
	f.Service = ""
	f.Start, f.End = time.Time{}, time.Time{}
	s.Put(f)
	cookie, csrf := login(t, s)
	_, body := do(t, http.MethodPost, s.URL+flowURLPath, `{"pageSize":10}`, map[string]string{"Cookie": cookie, "X-Csrf-Token": csrf})
	var env struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil || len(env.Data) != 1 {
		t.Fatalf("body = %s (%v)", body, err)
	}
	rec := env.Data[0]
	if rec["time"] != float64(1796126400000) {
		t.Errorf("time = %v, want epoch ms", rec["time"])
	}
	for _, absent := range []string{"service", "flow_start_time", "flow_end_time", "ips"} {
		if _, ok := rec[absent]; ok {
			t.Errorf("zero field %q should be omitted", absent)
		}
	}
	app := rec["application"].(map[string]any)
	if app["app"] != float64(123) {
		t.Errorf("application.app = %v (%T), want a number", app["app"], app["app"])
	}
	dst := rec["destination"].(map[string]any)
	if _, ok := dst["domains"]; !ok || strings.Contains(body, `"domains":null`) {
		t.Errorf("destination.domains missing or null: %v", dst)
	}
	if _, ok := rec["traffic_data"].(map[string]any)["bytes_total"]; !ok {
		t.Error("traffic_data.bytes_total missing")
	}
}

func TestAPIKeyMode(t *testing.T) {
	s := fakegw.New(t)
	s.SetAPIKey("test-key-not-real")
	body := `{"pageSize":10}`
	for name, hdr := range map[string]map[string]string{
		"missing":    nil,
		"wrong":      {"X-API-KEY": "test-key-wrong"},
		"empty":      {"X-API-KEY": ""},
		"lower case": {"X-API-KEY": "TEST-KEY-NOT-REAL"},
	} {
		if resp, _ := do(t, http.MethodPost, s.URL+flowURLPath, body, hdr); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s key: status = %d, want 401", name, resp.StatusCode)
		}
	}
	// A session does not stand in for the key once a key is configured.
	cookie, csrf := login(t, s)
	if resp, _ := do(t, http.MethodPost, s.URL+flowURLPath, body, map[string]string{"Cookie": cookie, "X-Csrf-Token": csrf}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("session without key: status = %d, want 401", resp.StatusCode)
	}
	// The right key needs no cookie and no CSRF token.
	if resp, _ := do(t, http.MethodPost, s.URL+flowURLPath, body, map[string]string{"X-API-KEY": "test-key-not-real"}); resp.StatusCode != http.StatusOK {
		t.Errorf("right key: status = %d, want 200", resp.StatusCode)
	}
}

func TestRequestHeadersAreRecorded(t *testing.T) {
	s := fakegw.New(t)
	s.SetAPIKey("test-key-not-real")
	do(t, http.MethodPost, s.URL+flowURLPath, `{"pageSize":10}`, map[string]string{"X-API-KEY": "test-key-not-real"})
	h := s.RequestHeaders()
	if len(h) != 1 || h[0].Get("X-Api-Key") != "test-key-not-real" {
		t.Fatalf("headers = %v", h)
	}
}
