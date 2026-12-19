package poller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
)

func statePath(t *testing.T) string { return filepath.Join(t.TempDir(), "state.json") }

func TestStateRoundTrip(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	h.put("a", 2*time.Minute, 3)
	h.put("b", 1*time.Minute, 1)
	h.poll()
	if evs := h.out.take(); len(evs) != 2 {
		t.Fatalf("first process emitted %d", len(evs))
	}
	h.restart(sp)
	h.clk.Advance(time.Minute)
	h.poll()
	if evs := h.out.take(); len(evs) != 0 {
		t.Fatalf("second process re-emitted %+v", evs)
	}
}

func TestRestartWithStateCarriesDeltas(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 4))
	h.poll()
	h.out.take()
	h.restart(sp)
	h.clk.Advance(time.Minute)
	h.gw.Put(fakegw.NewFlow("a", t0.Add(-2*time.Minute), 7))
	h.poll()
	evs := h.out.take()
	if len(evs) != 1 || evs[0].CountDelta != 3 || !evs[0].Update {
		t.Fatalf("events = %+v", evs)
	}
}

func TestMissingStateStartsFresh(t *testing.T) {
	h := newHarness(t, statePath(t))
	if h.rec.stateErrN("corrupt") != 0 {
		t.Error("missing file reported as corrupt")
	}
	h.put("a", 2*time.Minute, 2)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
}

func TestCorruptStateStartsFreshAndReports(t *testing.T) {
	sp := statePath(t)
	if err := os.WriteFile(sp, []byte("{not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, sp) // fatal if New errors
	if n := h.rec.stateErrN("corrupt"); n != 1 {
		t.Fatalf("StateError(corrupt) = %d, want 1", n)
	}
	h.put("a", 2*time.Minute, 2)
	h.poll()
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
	// The next start reads the rewritten file cleanly.
	h.restart(sp)
	if n := h.rec.stateErrN("corrupt"); n != 1 {
		t.Errorf("StateError(corrupt) = %d after restart, want still 1", n)
	}
}

func TestUnwritableStateStillDelivers(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	h := newHarness(t, filepath.Join(dir, "state.json"))
	h.put("a", 2*time.Minute, 2)
	if _, err := h.p.PollOnce(t.Context()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if evs := h.out.take(); len(evs) != 1 {
		t.Fatalf("events = %+v", evs)
	}
	if h.rec.stateErrN("write") == 0 {
		t.Error("StateError(write) not reported")
	}
}

func TestStateFileMode0600(t *testing.T) {
	sp := statePath(t)
	h := newHarness(t, sp)
	h.put("a", 2*time.Minute, 2)
	h.poll()
	fi, err := os.Stat(sp)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("mode = %o, want 600", m)
	}
	raw, _ := os.ReadFile(sp)
	var v struct{ Version int }
	if err := json.Unmarshal(raw, &v); err != nil || v.Version != 1 {
		t.Errorf("version = %d err = %v", v.Version, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(sp))
	if len(entries) != 1 {
		t.Errorf("leftover files in state dir: %v", entries)
	}
}
