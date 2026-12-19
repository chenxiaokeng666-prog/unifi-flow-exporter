// Package fakegw is an in-process fake of a UniFi gateway's login and
// traffic-flows endpoints, for tests. It speaks HTTPS on 127.0.0.1 and
// serialises records in the shape documented in testdata/flow_shapes.md.
package fakegw

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

const flowPath = "/proxy/network/v2/api/site/default/traffic-flows"

// Server is a fake gateway.
type Server struct {
	URL string

	srv *httptest.Server

	mu       sync.Mutex
	user     string
	pass     string
	flows    map[string]unifi.Flow
	sessions map[string]string // session token -> csrf token
	cap      int
	failN    int
	failCode int
	requests []string
	headers  []http.Header
	apiKey   string
}

// New starts a TLS fake gateway, closed by t.Cleanup. Default credentials are
// "example-user" / "example-pass".
func New(t testing.TB) *Server {
	s := &Server{
		user: "example-user", pass: "example-pass",
		flows: map[string]unifi.Flow{}, sessions: map[string]string{}, cap: 10000,
	}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	s.URL = s.srv.URL
	t.Cleanup(s.srv.Close)
	return s
}

// CACertPEM returns the PEM certificate that signs the server's TLS identity.
func (s *Server) CACertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.srv.Certificate().Raw})
}

// SetCredentials sets the accepted username and password.
func (s *Server) SetCredentials(user, pass string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.user, s.pass = user, pass
}

// SetAPIKey switches the flow endpoint to API key authentication: a request
// is accepted only with this key in the X-API-KEY header, and answers 401
// otherwise, whatever session it carries. An empty key turns the mode off.
func (s *Server) SetAPIKey(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKey = key
}

// Put inserts or replaces flows by ID. Times are held at millisecond precision.
func (s *Server) Put(f ...unifi.Flow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range f {
		s.flows[x.ID] = x
	}
}

// Remove deletes a flow by ID.
func (s *Server) Remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.flows, id)
}

// ExpireSessions makes the next authenticated request answer 401.
func (s *Server) ExpireSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = map[string]string{}
}

// FailNext makes the next n flow requests return status.
func (s *Server) FailNext(n, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failN, s.failCode = n, status
}

// SetCap sets the total number of records the gateway will report (default 10000).
func (s *Server) SetCap(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cap = n
}

// Requests returns "METHOD path" for every request received, in order.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// RequestHeaders returns the headers of every request received, in the order
// of Requests.
func (s *Server) RequestHeaders() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers...)
}

func randHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	s.headers = append(s.headers, r.Header.Clone())
	switch r.URL.Path {
	case "/api/auth/login":
		s.login(w, r)
	case "/api/auth/logout":
		s.logout(w, r)
	case flowPath:
		s.flowList(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct{ Username, Password string }
	raw, _ := io.ReadAll(r.Body)
	if json.Unmarshal(raw, &body) != nil || body.Username != s.user || body.Password != s.pass {
		http.Error(w, `{"message":"invalid credentials"}`, http.StatusUnauthorized)
		return
	}
	tok, csrf := randHex(), randHex()
	s.sessions[tok] = csrf
	http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: tok, Path: "/", HttpOnly: true, Secure: true})
	w.Header().Set("X-Csrf-Token", csrf)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{}`))
}

func (s *Server) session(r *http.Request) (csrf string, ok bool) {
	c, err := r.Cookie("TOKEN")
	if err != nil {
		return "", false
	}
	csrf, ok = s.sessions[c.Value]
	return csrf, ok
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, err := r.Cookie("TOKEN"); err == nil {
		delete(s.sessions, c.Value)
	}
	w.WriteHeader(http.StatusOK)
}

type flowQuery struct {
	From        int64    `json:"timestampFrom"`
	To          int64    `json:"timestampTo"`
	PageNumber  int      `json:"pageNumber"`
	PageSize    int      `json:"pageSize"`
	Actions     []string `json:"action"`
	Risks       []string `json:"risk"`
	Directions  []string `json:"direction"`
	PolicyTypes []string `json:"policy_type"`
}

func (s *Server) flowList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.failN > 0 {
		s.failN--
		http.Error(w, "fake gateway failure", s.failCode)
		return
	}
	if s.apiKey != "" {
		if got := r.Header.Get("X-API-KEY"); subtle.ConstantTimeCompare([]byte(got), []byte(s.apiKey)) != 1 {
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
	} else {
		csrf, ok := s.session(r)
		if !ok {
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Csrf-Token") != csrf {
			http.Error(w, `{"message":"missing or wrong CSRF token"}`, http.StatusForbidden)
			return
		}
	}
	var q flowQuery
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &q); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	for _, v := range append(append(append([]string{}, q.Actions...), q.Risks...), q.Directions...) {
		if v != strings.ToLower(v) {
			http.Error(w, `{"message":"action, risk and direction must be lower case"}`, http.StatusBadRequest)
			return
		}
	}
	if q.PageNumber < 0 || q.PageSize <= 0 {
		http.Error(w, "bad paging", http.StatusBadRequest)
		return
	}

	var match []unifi.Flow
	for _, f := range s.flows {
		ms := f.Time.UnixMilli()
		if (q.From != 0 && ms < q.From) || (q.To != 0 && ms > q.To) {
			continue
		}
		if !in(q.Actions, f.Action) || !in(q.Risks, f.Risk) || !in(q.Directions, f.Direction) || !policyIn(q.PolicyTypes, f.Policies) {
			continue
		}
		match = append(match, f)
	}
	sort.Slice(match, func(i, j int) bool {
		if !match[i].Time.Equal(match[j].Time) {
			return match[i].Time.After(match[j].Time)
		}
		return match[i].ID < match[j].ID
	})
	orMore := len(match) > s.cap
	if orMore {
		match = match[:s.cap]
	}
	total := len(match)
	lo := min(q.PageNumber*q.PageSize, total)
	hi := min(lo+q.PageSize, total)
	data := make([]wireFlow, 0, hi-lo)
	for _, f := range match[lo:hi] {
		data = append(data, toWire(f))
	}
	resp := map[string]any{
		"data":                data,
		"has_next":            hi < total,
		"or_more":             orMore,
		"page_number":         q.PageNumber,
		"total_element_count": total,
		"total_page_count":    (total + q.PageSize - 1) / q.PageSize,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func in(set []string, v string) bool {
	if len(set) == 0 {
		return true
	}
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func policyIn(set []string, ps []unifi.Policy) bool {
	if len(set) == 0 {
		return true
	}
	for _, p := range ps {
		if in(set, p.Type) {
			return true
		}
	}
	return false
}

// NewFlow returns an invented but complete record. t is held at millisecond
// precision and UTC so a record survives a round trip unchanged.
func NewFlow(id string, t time.Time, count int) unifi.Flow {
	t = time.UnixMilli(t.UnixMilli()).UTC()
	return unifi.Flow{
		ID: id, Time: t, Start: t.Add(-2 * time.Second), End: t,
		Action: "blocked", Risk: "low", Direction: "incoming", Protocol: "TCP",
		Service: "https", App: "123", AppCategory: "7", Count: count,
		DurationMS: 2000, BytesTotal: 1500, PacketsTotal: 12,
		InNetworkID: "net-in-1", InNetworkName: "Example WAN",
		OutNetworkID: "net-out-1", OutNetworkName: "Example LAN",
		Source: unifi.Endpoint{
			ID: "src-" + id, IP: "198.51.100.7", Port: 51514, Region: "XX",
			ZoneID: "zone-ext", ZoneName: "External",
		},
		Destination: unifi.Endpoint{
			ID: "dst-" + id, IP: "10.0.0.20", MAC: "02:00:00:00:00:20", Port: 443,
			ZoneID: "zone-int", ZoneName: "Internal", Domains: []string{"host.example.com"},
		},
		Policies: []unifi.Policy{{
			ID: "pol-1", Name: "Example Region Block", Type: "PROTECTION", InternalType: "REGION_BLOCKING",
		}},
	}
}

// ---- gateway wire shape (see testdata/flow_shapes.md) ----

type wireFlow struct {
	ID          string       `json:"id"`
	Time        int64        `json:"time"`
	Action      string       `json:"action"`
	Risk        string       `json:"risk"`
	Direction   string       `json:"direction"`
	Protocol    string       `json:"protocol"`
	Count       int          `json:"count"`
	Service     string       `json:"service,omitempty"`
	FlowStart   int64        `json:"flow_start_time,omitempty"`
	FlowEnd     int64        `json:"flow_end_time,omitempty"`
	DurationMS  int64        `json:"duration_milliseconds,omitempty"`
	NextAI      []any        `json:"next_ai"`
	Application *wireApp     `json:"application,omitempty"`
	TrafficData *wireTraffic `json:"traffic_data,omitempty"`
	In          *wireNet     `json:"in,omitempty"`
	Out         *wireNet     `json:"out,omitempty"`
	Source      wireEndpoint `json:"source"`
	Destination wireDest     `json:"destination"`
	Policies    []wirePolicy `json:"policies,omitempty"`
	IPS         *wireIPS     `json:"ips,omitempty"`
}

type wireApp struct {
	App any `json:"app,omitempty"`
	Cat any `json:"cat,omitempty"`
}

type wireTraffic struct {
	BytesTotal   int64 `json:"bytes_total,omitempty"`
	PacketsTotal int64 `json:"packets_total,omitempty"`
	BytesRx      int64 `json:"bytes_rx,omitempty"`
	BytesTx      int64 `json:"bytes_tx,omitempty"`
	PacketsRx    int64 `json:"packets_rx,omitempty"`
	PacketsTx    int64 `json:"packets_tx,omitempty"`
}

type wireNet struct {
	NetworkID   string `json:"network_id,omitempty"`
	NetworkName string `json:"network_name,omitempty"`
}

type wireEndpoint struct {
	ID          string   `json:"id,omitempty"`
	IP          string   `json:"ip,omitempty"`
	MAC         string   `json:"mac,omitempty"`
	Region      string   `json:"region,omitempty"`
	Subnet      string   `json:"subnet,omitempty"`
	Port        int      `json:"port,omitempty"`
	ClientName  string   `json:"client_name,omitempty"`
	HostName    string   `json:"host_name,omitempty"`
	ClientOUI   string   `json:"client_oui,omitempty"`
	DeviceName  string   `json:"device_name,omitempty"`
	DeviceModel string   `json:"device_model,omitempty"`
	NetworkID   string   `json:"network_id,omitempty"`
	NetworkName string   `json:"network_name,omitempty"`
	ZoneID      string   `json:"zone_id,omitempty"`
	ZoneName    string   `json:"zone_name,omitempty"`
	Domains     []string `json:"domains,omitempty"`
}

// wireDest always carries "domains", possibly empty, as the gateway does.
type wireDest struct {
	wireEndpoint
	Domains []string `json:"domains"`
}

type wirePolicy struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	Type         string `json:"type,omitempty"`
	InternalType string `json:"internal_type,omitempty"`
	IPSCategory  string `json:"ips_category,omitempty"`
}

type wireIPS struct {
	Signature           string `json:"signature,omitempty"`
	SignatureClass      string `json:"signature_class,omitempty"`
	CategoryName        string `json:"category_name,omitempty"`
	Description         string `json:"description,omitempty"`
	SignatureID         int64  `json:"signature_id,omitempty"`
	SessionID           int64  `json:"session_id,omitempty"`
	RelevantCVE         string `json:"relevant_cve,omitempty"`
	AffectedProduct     string `json:"affected_product,omitempty"`
	PotentialRisk       string `json:"alarm_category_potential_risk,omitempty"`
	AdvancedInformation string `json:"advanced_information,omitempty"`
	EnhancedDetection   bool   `json:"enhanced_detection,omitempty"`
}

// numeric emits a number when v is one, as the gateway does for app and cat.
func numeric(v string) any {
	if v == "" {
		return nil
	}
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	return v
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func toEndpoint(e unifi.Endpoint) wireEndpoint {
	return wireEndpoint{
		ID: e.ID, IP: e.IP, MAC: e.MAC, Region: e.Region, Subnet: e.Subnet, Port: e.Port,
		ClientName: e.ClientName, HostName: e.HostName, ClientOUI: e.ClientOUI,
		DeviceName: e.DeviceName, DeviceModel: e.DeviceModel,
		NetworkID: e.NetworkID, NetworkName: e.NetworkName, ZoneID: e.ZoneID, ZoneName: e.ZoneName,
		Domains: e.Domains,
	}
}

func toWire(f unifi.Flow) wireFlow {
	w := wireFlow{
		ID: f.ID, Time: ms(f.Time), Action: f.Action, Risk: f.Risk, Direction: f.Direction,
		Protocol: f.Protocol, Count: f.Count, Service: f.Service,
		FlowStart: ms(f.Start), FlowEnd: ms(f.End), DurationMS: f.DurationMS,
		NextAI: []any{}, Source: toEndpoint(f.Source),
	}
	d := toEndpoint(f.Destination)
	w.Destination = wireDest{wireEndpoint: d, Domains: f.Destination.Domains}
	if w.Destination.Domains == nil {
		w.Destination.Domains = []string{}
	}
	if f.App != "" || f.AppCategory != "" {
		w.Application = &wireApp{App: numeric(f.App), Cat: numeric(f.AppCategory)}
	}
	if t := (wireTraffic{f.BytesTotal, f.PacketsTotal, f.BytesRx, f.BytesTx, f.PacketsRx, f.PacketsTx}); t != (wireTraffic{}) {
		w.TrafficData = &t
	}
	if f.InNetworkID != "" || f.InNetworkName != "" {
		w.In = &wireNet{f.InNetworkID, f.InNetworkName}
	}
	if f.OutNetworkID != "" || f.OutNetworkName != "" {
		w.Out = &wireNet{f.OutNetworkID, f.OutNetworkName}
	}
	for _, p := range f.Policies {
		w.Policies = append(w.Policies, wirePolicy(p))
	}
	if f.IPS != nil {
		i := f.IPS
		w.IPS = &wireIPS{
			i.Signature, i.SignatureClass, i.CategoryName, i.Description, i.SignatureID, i.SessionID,
			i.RelevantCVE, i.AffectedProduct, i.PotentialRisk, i.AdvancedInformation, i.EnhancedDetection,
		}
	}
	return w
}
