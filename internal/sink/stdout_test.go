package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
	"github.com/faradayfan/unifi-flow-exporter/internal/unifi"
)

func testEvent(id, action string, at time.Time) poller.Event {
	return poller.Event{Site: "default", CountDelta: 1, Flow: unifi.Flow{
		ID: id, Time: at, Action: action, Risk: "low", Direction: "outgoing", Count: 1,
		Source:      unifi.Endpoint{IP: "10.0.0.5", MAC: "02:00:00:aa:bb:cc", ClientName: "example-laptop"},
		Destination: unifi.Endpoint{IP: "203.0.113.9", Region: "DE", Domains: []string{"host.example.com"}},
		Policies:    []unifi.Policy{{Name: "p", Type: "CLIENT_CONTENT_FILTERING", InternalType: "x"}},
	}}
}

func TestStdoutOneLinePerFlow(t *testing.T) {
	var buf bytes.Buffer
	s := NewStdout(&buf)
	if s.Name() != "stdout" {
		t.Errorf("name %q", s.Name())
	}
	lines := []flow.Line{mkLine("a", "blocked", t0), mkLine("b", "blocked", t0.Add(time.Second))}
	if err := s.Write(context.Background(), lines); err != nil {
		t.Fatal(err)
	}
	out := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(out) != 2 {
		t.Fatalf("lines = %d: %q", len(out), buf.String())
	}
	for i, l := range out {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
	}
}

type fakeSink struct {
	name string
	err  error
	got  [][]byte
}

func (f *fakeSink) Name() string { return f.name }
func (f *fakeSink) Write(_ context.Context, ls []flow.Line) error {
	for _, l := range ls {
		f.got = append(f.got, l.JSON())
	}
	return f.err
}

type fakeRec struct {
	errs    []string
	written map[string]int
	events  []poller.Event
}

func (r *fakeRec) OutputError(s string) { r.errs = append(r.errs, s) }
func (r *fakeRec) LinesWritten(s string, n int) {
	if r.written == nil {
		r.written = map[string]int{}
	}
	r.written[s] += n
}
func (r *fakeRec) ObserveEvents(evs []poller.Event) { r.events = append(r.events, evs...) }

func TestPipelineFailsWhenAnySinkFails(t *testing.T) {
	ok, bad := &fakeSink{name: "ok"}, &fakeSink{name: "bad", err: errors.New("boom")}
	rec := &fakeRec{}
	p := NewPipeline(flow.Options{ClientIdentity: flow.IdentityKeep, Destinations: flow.DestinationsKeep}, nil, rec, ok, bad)
	err := p.Emit(context.Background(), []poller.Event{testEvent("a", "blocked", t0)})
	if !errors.Is(err, ErrOutput) {
		t.Fatalf("err = %v, want ErrOutput", err)
	}
	if len(rec.events) != 0 {
		t.Error("events observed despite a failed sink")
	}
	if len(rec.errs) != 1 || rec.errs[0] != "bad" || rec.written["ok"] != 1 {
		t.Errorf("errs=%v written=%v", rec.errs, rec.written)
	}

	// Success path with a filter.
	ok2 := &fakeSink{name: "ok"}
	rec2 := &fakeRec{}
	keep := func(e poller.Event) bool { return e.Flow.ID != "drop" }
	p2 := NewPipeline(flow.Options{ClientIdentity: flow.IdentityKeep, Destinations: flow.DestinationsKeep}, keep, rec2, ok2)
	err = p2.Emit(context.Background(), []poller.Event{testEvent("a", "blocked", t0), testEvent("drop", "blocked", t0)})
	if err != nil || len(ok2.got) != 1 || len(rec2.events) != 1 {
		t.Errorf("err=%v lines=%d events=%d", err, len(ok2.got), len(rec2.events))
	}
}

func TestPipelineAppliesPrivacy(t *testing.T) {
	a, b := &fakeSink{name: "a"}, &fakeSink{name: "b"}
	o := flow.Options{ClientIdentity: flow.IdentityHash, HashKey: []byte("k"), Destinations: flow.DestinationsKeep}
	p := NewPipeline(o, nil, &fakeRec{}, a, b)
	if err := p.Emit(context.Background(), []poller.Event{testEvent("a", "blocked", t0)}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*fakeSink{a, b} {
		if len(s.got) != 1 {
			t.Fatalf("%s got %d", s.name, len(s.got))
		}
		if bytes.Contains(bytes.ToLower(s.got[0]), []byte("02:00:00:aa:bb:cc")) || bytes.Contains(s.got[0], []byte("example-laptop")) {
			t.Errorf("%s leaked identity: %s", s.name, s.got[0])
		}
	}
}
