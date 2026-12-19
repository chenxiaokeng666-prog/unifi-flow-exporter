package unifi_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

const (
	testUser = "example-user"
	testPass = "example-pass-3141"
	site     = "default"
)

var base = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func newClient(t *testing.T, s *fakegw.Server, mod func(*unifi.Config)) *unifi.Client {
	t.Helper()
	s.SetCredentials(testUser, testPass)
	cfg := unifi.Config{
		BaseURL: s.URL, PathPrefix: "/proxy/network",
		Username: testUser, Password: testPass, InsecureSkipVerify: true,
	}
	if mod != nil {
		mod(&cfg)
	}
	c, err := unifi.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func count(reqs []string, want string) int {
	n := 0
	for _, r := range reqs {
		if r == want {
			n++
		}
	}
	return n
}

func TestFlowsLogsInAndReturnsFlows(t *testing.T) {
	s := fakegw.New(t)
	f1 := fakegw.NewFlow("id-1", base, 1)
	f2 := fakegw.NewFlow("id-2", base.Add(time.Minute), 4)
	f3 := fakegw.NewFlow("id-3", base.Add(2*time.Minute), 2)
	s.Put(f1, f2, f3)
	c := newClient(t, s, nil)

	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 3 || page.Total != 3 || page.HasNext || page.OrMore || page.Skipped != 0 {
		t.Fatalf("page = %+v", page)
	}
	if page.Flows[0].ID != "id-3" || page.Flows[1].ID != "id-2" || page.Flows[2].ID != "id-1" {
		t.Fatalf("not newest first: %s %s %s", page.Flows[0].ID, page.Flows[1].ID, page.Flows[2].ID)
	}
	if !reflect.DeepEqual(page.Flows[1], f2) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", page.Flows[1], f2)
	}
	if count(s.Requests(), "POST /api/auth/login") != 1 {
		t.Fatalf("requests = %v", s.Requests())
	}
}

func TestFlowsSendsFiltersAndWindow(t *testing.T) {
	s := fakegw.New(t)
	blocked := fakegw.NewFlow("blocked-in", base, 1)
	blocked.Action = "blocked"
	allowed := fakegw.NewFlow("allowed-in", base, 1)
	allowed.Action = "allowed"
	early := fakegw.NewFlow("blocked-early", base.Add(-time.Hour), 1)
	early.Action = "blocked"
	late := fakegw.NewFlow("blocked-late", base.Add(time.Hour), 1)
	late.Action = "blocked"
	s.Put(blocked, allowed, early, late)
	c := newClient(t, s, nil)

	page, err := c.Flows(context.Background(), site, unifi.Query{
		From: base.Add(-time.Minute), To: base.Add(time.Minute), PageSize: 10,
		Actions: []string{"blocked"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Flows[0].ID != "blocked-in" {
		t.Fatalf("flows = %+v", page.Flows)
	}
}

func TestFlowsPaging(t *testing.T) {
	s := fakegw.New(t)
	for i := 0; i < 2500; i++ {
		s.Put(fakegw.NewFlow(fmt.Sprintf("id-%04d", i), base.Add(time.Duration(i)*time.Second), 1))
	}
	c := newClient(t, s, nil)
	seen := map[string]bool{}
	for p := 0; p < 3; p++ {
		page, err := c.Flows(context.Background(), site, unifi.Query{PageNumber: p, PageSize: 1000})
		if err != nil {
			t.Fatal(err)
		}
		wantLen, wantNext := 1000, true
		if p == 2 {
			wantLen, wantNext = 500, false
		}
		if len(page.Flows) != wantLen || page.HasNext != wantNext || page.Total != 2500 {
			t.Fatalf("page %d: len %d next %v total %d", p, len(page.Flows), page.HasNext, page.Total)
		}
		for _, f := range page.Flows {
			seen[f.ID] = true
		}
	}
	if len(seen) != 2500 {
		t.Fatalf("distinct flows = %d", len(seen))
	}
}

func TestOrMoreWhenCapped(t *testing.T) {
	s := fakegw.New(t)
	s.SetCap(100)
	for i := 0; i < 150; i++ {
		s.Put(fakegw.NewFlow(fmt.Sprintf("id-%03d", i), base.Add(time.Duration(i)*time.Second), 1))
	}
	c := newClient(t, s, nil)
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if !page.OrMore || page.Total != 100 || len(page.Flows) != 100 {
		t.Fatalf("page: orMore %v total %d len %d", page.OrMore, page.Total, len(page.Flows))
	}
}

func TestReloginOnce(t *testing.T) {
	s := fakegw.New(t)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	c := newClient(t, s, nil)
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	s.ExpireSessions()
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 {
		t.Fatalf("flows = %d", len(page.Flows))
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n != 2 {
		t.Fatalf("logins = %d, want 2 (one initial, one re-login): %v", n, s.Requests())
	}
}

func TestSecond401IsErrAuth(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, func(cfg *unifi.Config) { cfg.Password = "wrong-password-xyz" })
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if n := count(s.Requests(), "POST /api/auth/login"); n > 2 {
		t.Fatalf("login attempts = %d", n)
	}
	for _, secret := range []string{"wrong-password-xyz", testUser} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks credential %q: %v", secret, err)
		}
	}
}

// A gateway that logs in fine but always answers 401 to the flow request.
func TestRepeated401AfterLoginIsErrAuth(t *testing.T) {
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			logins++
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: testUser, Password: testPass})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Flows(context.Background(), site, unifi.Query{}); !errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if logins != 2 {
		t.Fatalf("logins = %d, want 2", logins)
	}
}

func TestAPIErrorCarriesStatus(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	s.FailNext(1, 500)
	_, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	var ae *unifi.APIError
	if !errors.As(err, &ae) || ae.Status != 500 {
		t.Fatalf("err = %v, want *APIError 500", err)
	}
	if len(ae.Body) > 512 {
		t.Fatalf("body not truncated: %d", len(ae.Body))
	}
}

// rawServer serves a fixed JSON body for the flow request, after a login.
func rawServer(t *testing.T, body string) *unifi.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := unifi.New(unifi.Config{BaseURL: srv.URL, Username: testUser, Password: testPass})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUnknownAndMissingFieldsDecode(t *testing.T) {
	c := rawServer(t, `{"data":[{
		"id":"rec-1","time":1796126400000,"action":"blocked","risk":"low","direction":"incoming",
		"protocol":"TCP","future_field":{"a":[1,2]},"next_ai":[],
		"source":{"id":"s","ip":"192.0.2.10","port":"443","client_fingerprint":{"x":1},"surprise":true},
		"destination":{"id":"d","ip":"198.51.100.5","port":80,"domains":"not-a-list"},
		"traffic_data":{"bytes_total":"1200","packets_total":12.0},
		"policies":[{"name":"p","type":"PROTECTION","internal_type":"REGION_BLOCKING"},"junk"],
		"application":{"app":42,"cat":"7"}
	}],"has_next":"false","or_more":false,"total_element_count":"1","extra":1}`)
	page, err := c.Flows(context.Background(), site, unifi.Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Skipped != 0 || page.Total != 1 {
		t.Fatalf("page = %+v", page)
	}
	f := page.Flows[0]
	if f.Service != "" || !f.End.IsZero() || !f.Start.IsZero() || f.Count != 0 || f.DurationMS != 0 {
		t.Fatalf("absent fields not zero: %+v", f)
	}
	if f.Source.Port != 443 || f.Destination.Port != 80 || len(f.Destination.Domains) != 0 {
		t.Fatalf("endpoints = %+v / %+v", f.Source, f.Destination)
	}
	if f.BytesTotal != 1200 || f.PacketsTotal != 12 || f.App != "42" || f.AppCategory != "7" {
		t.Fatalf("flow = %+v", f)
	}
	if !f.Time.Equal(time.UnixMilli(1796126400000)) || f.Time.Location() != time.UTC {
		t.Fatalf("time = %v", f.Time)
	}
	if len(f.Policies) != 2 || f.Policies[0].Name != "p" {
		t.Fatalf("policies = %+v", f.Policies)
	}
}

func TestRecordWithoutIDIsDropped(t *testing.T) {
	c := rawServer(t, `{"data":[
		{"time":1796126400000,"action":"blocked"},
		{"id":"no-time","action":"blocked"},
		{"id":"ok","time":1796126400000,"action":"blocked"},
		42
	],"has_next":false}`)
	page, err := c.Flows(context.Background(), site, unifi.Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 || page.Flows[0].ID != "ok" || page.Skipped != 3 {
		t.Fatalf("page = %+v", page)
	}
}

func TestCAFileVerifies(t *testing.T) {
	s := fakegw.New(t)
	s.SetCredentials(testUser, testPass)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, s.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	good, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass, CAFile: caPath})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := good.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil || len(page.Flows) != 1 {
		t.Fatalf("with CA: %v %+v", err, page)
	}

	bad, err := unifi.New(unifi.Config{BaseURL: s.URL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass})
	if err != nil {
		t.Fatal(err)
	}
	_, err = bad.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("err = %v, want x509 unknown authority", err)
	}
	if !strings.Contains(err.Error(), "CA file") {
		t.Fatalf("error does not mention the CA option: %v", err)
	}
	if strings.Contains(err.Error(), testPass) {
		t.Fatal("error leaks password")
	}
}

func TestOnlyAllowedRequests(t *testing.T) {
	s := fakegw.New(t)
	s.Put(fakegw.NewFlow("id-1", base, 1))
	c := newClient(t, s, nil)
	ctx := context.Background()
	_, _ = c.Flows(ctx, site, unifi.Query{PageSize: 10})
	s.ExpireSessions()
	_, _ = c.Flows(ctx, site, unifi.Query{PageSize: 10})
	s.FailNext(1, 500)
	_, _ = c.Flows(ctx, site, unifi.Query{PageSize: 10})
	_ = c.Close(ctx)
	allowed := map[string]bool{
		"POST /api/auth/login":                                  true,
		"POST /api/auth/logout":                                 true,
		"POST /proxy/network/v2/api/site/default/traffic-flows": true,
	}
	reqs := s.Requests()
	if len(reqs) == 0 {
		t.Fatal("no requests recorded")
	}
	for _, r := range reqs {
		if !allowed[r] {
			t.Errorf("unexpected request %q", r)
		}
	}
}

func TestCloseLogsOut(t *testing.T) {
	s := fakegw.New(t)
	c := newClient(t, s, nil)
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("Close before login: %v", err)
	}
	if len(s.Requests()) != 0 {
		t.Fatalf("Close before login sent %v", s.Requests())
	}
	if _, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10}); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count(s.Requests(), "POST /api/auth/logout") != 1 {
		t.Fatalf("requests = %v", s.Requests())
	}
}

func TestIPSAndNetworksDecode(t *testing.T) {
	s := fakegw.New(t)
	f := fakegw.NewFlow("ips-1", base, 3)
	f.IPS = &unifi.IPS{
		Signature: "EXAMPLE sig", SignatureClass: "trojan-activity", CategoryName: "Example Category",
		Description: "invented description", SignatureID: 2000001, SessionID: 99,
		RelevantCVE: "CVE-0000-0000", AffectedProduct: "example-product", PotentialRisk: "Medium",
		AdvancedInformation: "invented", EnhancedDetection: true,
	}
	f.InNetworkID, f.InNetworkName = "net-in", "Example LAN"
	f.OutNetworkID, f.OutNetworkName = "net-out", "Example WAN"
	f.BytesRx, f.BytesTx, f.PacketsRx, f.PacketsTx = 100, 200, 3, 4
	s.Put(f)
	c := newClient(t, s, nil)
	page, err := c.Flows(context.Background(), site, unifi.Query{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Flows) != 1 {
		t.Fatalf("flows = %d", len(page.Flows))
	}
	got := page.Flows[0]
	if got.IPS == nil || !reflect.DeepEqual(*got.IPS, *f.IPS) {
		t.Fatalf("ips = %+v, want %+v", got.IPS, f.IPS)
	}
	if got.InNetworkName != "Example LAN" || got.OutNetworkName != "Example WAN" ||
		got.InNetworkID != "net-in" || got.OutNetworkID != "net-out" {
		t.Fatalf("networks = %+v", got)
	}
	if got.BytesRx != 100 || got.BytesTx != 200 || got.PacketsRx != 3 || got.PacketsTx != 4 {
		t.Fatalf("rx/tx = %+v", got)
	}
}

// recorder is a plain HTTP server that records every request it receives.
type recorder struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []string
	bodies []string
}

func newRecorder(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *recorder {
	t.Helper()
	rec := &recorder{}
	rec.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, r.Method+" "+r.URL.Path)
		rec.bodies = append(rec.bodies, string(b))
		rec.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(rec.srv.Close)
	return rec
}

func (r *recorder) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reqs...)
}

func redirectClient(t *testing.T, baseURL string) *unifi.Client {
	t.Helper()
	c, err := unifi.New(unifi.Config{BaseURL: baseURL, PathPrefix: "/proxy/network", Username: testUser, Password: testPass})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func assertAPIStatus(t *testing.T, err error, status int) {
	t.Helper()
	var ae *unifi.APIError
	if !errors.As(err, &ae) || ae.Status != status {
		t.Fatalf("err = %v, want *APIError with status %d", err, status)
	}
	if errors.Is(err, unifi.ErrAuth) {
		t.Fatalf("redirect reported as ErrAuth: %v", err)
	}
}

func TestLoginRedirect302IsAPIErrorNotFollowed(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/other", http.StatusFound)
	})
	c := redirectClient(t, gw.srv.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusFound)
	if got := target.requests(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
	if got := gw.requests(); len(got) != 1 || got[0] != "POST /api/auth/login" {
		t.Fatalf("gateway requests = %v", got)
	}
}

func TestLoginRedirect307DoesNotReplayCredentials(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/api/auth/login", http.StatusTemporaryRedirect)
	})
	c := redirectClient(t, gw.srv.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusTemporaryRedirect)
	target.mu.Lock()
	defer target.mu.Unlock()
	if len(target.reqs) != 0 || len(target.bodies) != 0 {
		t.Fatalf("second server received requests %v bodies %v", target.reqs, target.bodies)
	}
}

func TestFlowsRedirectAfterLoginIsAPIError(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.Header().Set("X-Csrf-Token", "token")
			return
		}
		http.Redirect(w, r, target.srv.URL+"/other", http.StatusFound)
	})
	c := redirectClient(t, gw.srv.URL)
	_, err := c.Flows(context.Background(), site, unifi.Query{})
	assertAPIStatus(t, err, http.StatusFound)
	if got := target.requests(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
	allowed := map[string]bool{
		"POST /api/auth/login": true, "POST /api/auth/logout": true,
		"POST /proxy/network/v2/api/site/default/traffic-flows": true,
	}
	for _, r := range gw.requests() {
		if !allowed[r] {
			t.Errorf("unexpected request %q", r)
		}
	}
}

func TestLogoutRedirectIsNotFollowed(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {})
	gw := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/logout" {
			http.Redirect(w, r, target.srv.URL+"/other", http.StatusFound)
			return
		}
		w.Header().Set("X-Csrf-Token", "token")
		_, _ = w.Write([]byte(`{"data":[]}`))
	})
	c := redirectClient(t, gw.srv.URL)
	if _, err := c.Flows(context.Background(), site, unifi.Query{}); err != nil {
		t.Fatal(err)
	}
	assertAPIStatus(t, c.Close(context.Background()), http.StatusFound)
	if got := target.requests(); len(got) != 0 {
		t.Fatalf("redirect target received %v", got)
	}
}
