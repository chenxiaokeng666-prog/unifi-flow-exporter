package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
)

const (
	lokiPath         = "/loki/api/v1/push"
	defaultJob       = "unifi-flows"
	defaultBatchSize = 500
	defaultTimeout   = 10 * time.Second
	maxErrBody       = 256
)

// LokiConfig configures the Loki sink.
type LokiConfig struct {
	URL                      string // base URL; /loki/api/v1/push is appended unless URL already ends with it
	Job                      string // default "unifi-flows"
	Site                     string
	StaticLabels             map[string]string
	BasicUser, BasicPassword string
	BearerToken, TenantID    string
	Headers                  map[string]string
	Timeout                  time.Duration // default 10s
	BatchSize                int           // default 500 lines per request
}

type loki struct {
	cfg    LokiConfig
	target string
	client *http.Client
}

// NewLoki returns a sink that pushes lines to a Loki-compatible endpoint.
func NewLoki(cfg LokiConfig) (Sink, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		// Never echo the URL: it may carry credentials.
		return nil, errors.New("loki: URL must be an absolute http or https URL")
	}
	if !strings.HasSuffix(u.Path, lokiPath) {
		u.Path = strings.TrimRight(u.Path, "/") + lokiPath
	}
	if cfg.Job == "" {
		cfg.Job = defaultJob
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultBatchSize
	}
	return &loki{cfg: cfg, target: u.String(), client: &http.Client{
		Timeout: cfg.Timeout,
		// Never follow redirects: they would forward credentials and the body.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (l *loki) Name() string { return "loki" }

type stream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

func (l *loki) Write(ctx context.Context, lines []flow.Line) error {
	// Sort once so values stay ascending across batches.
	lines = append([]flow.Line(nil), lines...)
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].Time().Before(lines[j].Time()) })
	for len(lines) > 0 {
		n := min(l.cfg.BatchSize, len(lines))
		if err := l.push(ctx, lines[:n]); err != nil {
			return err
		}
		lines = lines[n:]
	}
	return nil
}

func (l *loki) labels(ln flow.Line) map[string]string {
	m := map[string]string{}
	for k, v := range l.cfg.StaticLabels {
		m[k] = v
	}
	for k, v := range ln.Labels() {
		m[k] = v
	}
	m["job"] = l.cfg.Job
	site := ln.Site
	if site == "" {
		site = l.cfg.Site
	}
	if site != "" {
		m["site"] = site
	}
	return m
}

func labelKey(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%q=%q,", k, m[k])
	}
	return b.String()
}

func (l *loki) push(ctx context.Context, lines []flow.Line) error {
	sorted := append([]flow.Line(nil), lines...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Time().Before(sorted[j].Time()) })
	byKey := map[string]*stream{}
	var order []*stream
	for _, ln := range sorted {
		lb := l.labels(ln)
		k := labelKey(lb)
		st, ok := byKey[k]
		if !ok {
			st = &stream{Stream: lb}
			byKey[k] = st
			order = append(order, st)
		}
		st.Values = append(st.Values, [2]string{strconv.FormatInt(ln.Time().UnixNano(), 10), string(ln.JSON())})
	}
	body, err := json.Marshal(struct {
		Streams []*stream `json:"streams"`
	}{order})
	if err != nil {
		return fmt.Errorf("loki: encoding push request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.target, bytes.NewReader(body))
	if err != nil {
		return errors.New("loki: building request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range l.cfg.Headers {
		req.Header.Set(k, v)
	}
	if l.cfg.TenantID != "" {
		req.Header.Set("X-Scope-OrgID", l.cfg.TenantID)
	}
	switch {
	case l.cfg.BearerToken != "":
		req.Header.Set("Authorization", "Bearer "+l.cfg.BearerToken)
	case l.cfg.BasicUser != "" || l.cfg.BasicPassword != "":
		req.SetBasicAuth(l.cfg.BasicUser, l.cfg.BasicPassword)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		// url.Error carries the request URL, which may hold credentials: keep
		// only the underlying cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("loki: push failed: %s", l.scrub(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		// Scrub before cutting so a secret split by the cut cannot survive.
		b := l.scrub(string(raw))
		if len(b) > maxErrBody {
			b = b[:maxErrBody]
		}
		return fmt.Errorf("loki: push returned HTTP %d: %s", resp.StatusCode, b)
	}
	return nil
}

// scrub removes configured credentials from text that came from outside.
func (l *loki) scrub(s string) string {
	secrets := []string{l.cfg.BasicPassword, l.cfg.BearerToken, l.cfg.TenantID}
	for _, v := range l.cfg.Headers {
		secrets = append(secrets, v)
	}
	if u, err := url.Parse(l.cfg.URL); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			secrets = append(secrets, pw)
		}
	}
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}
