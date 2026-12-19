package unifi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// get makes one request on a fresh connection and reports whether the TLS
// session was resumed.
func get(t *testing.T, cfg *tls.Config, url string) (resumed bool, err error) {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	req, rerr := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if rerr != nil {
		t.Fatal(rerr)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.TLS.DidResume, nil
}

// The pin must also hold on a resumed session, where VerifyPeerCertificate is
// not called.
func TestPinHoldsOnResumedSession(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(sum[:])
	wrong := strings.Repeat("ab", 32)
	cache := tls.NewLRUClientSessionCache(8)

	goodCfg, err := newTLSConfig(Config{CertFingerprint: good})
	if err != nil {
		t.Fatal(err)
	}
	goodCfg.ClientSessionCache = cache
	if resumed, err := get(t, goodCfg, srv.URL); err != nil || resumed {
		t.Fatalf("first connection: resumed=%v err=%v", resumed, err)
	}
	if resumed, err := get(t, goodCfg, srv.URL); err != nil || !resumed {
		t.Fatalf("second connection must resume the session (resumed=%v, err=%v): the test would prove nothing", resumed, err)
	}

	wrongCfg, err := newTLSConfig(Config{CertFingerprint: wrong})
	if err != nil {
		t.Fatal(err)
	}
	wrongCfg.ClientSessionCache = cache
	if _, err := get(t, wrongCfg, srv.URL); err == nil {
		t.Fatal("a wrong pin was accepted on a resumed session")
	} else if !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("error does not name the fingerprint option: %v", err)
	}
}

func TestPinFailsClosedWithoutPeerCertificate(t *testing.T) {
	cfg, err := newTLSConfig(Config{CertFingerprint: strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyConnection == nil {
		t.Fatal("pin check is not in VerifyConnection")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("a connection without a peer certificate was accepted")
	}
}
