package poller

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/faradayfan/unifi-flow-exporter/internal/fakegw"
)

// TestPropertyDeltasSumToCount drives random sequences of gateway and exporter
// events and checks the central invariant: for every record the poller can
// still see, the delivered deltas sum to the record's count, and no delta is
// ever zero or negative.
func TestPropertyDeltasSumToCount(t *testing.T) {
	for seed := int64(1); seed <= 200; seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) { runProperty(t, seed) })
	}
}

func runProperty(t *testing.T, seed int64) {
	rng := rand.New(rand.NewSource(seed))
	fail := func(format string, a ...any) {
		t.Helper()
		t.Fatalf("seed=%d: "+format, append([]any{seed}, a...)...)
	}
	sp := statePath(t)
	h := newHarness(t, sp)

	type rec struct {
		time       time.Time
		count      int
		lastGrowth time.Time
	}
	flows := map[string]*rec{}
	var order []string
	delivered := map[string]int{}
	failLeft := 0
	next := 0
	watch := h.p.opt.Watch

	pollNow := func() {
		if failLeft > 0 {
			failLeft--
			h.out.setFail(true)
		} else {
			h.out.setFail(false)
		}
		_, _ = h.p.PollOnce(t.Context())
		for _, e := range h.out.take() {
			if e.CountDelta <= 0 {
				fail("non-positive delta %d for %s", e.CountDelta, e.Flow.ID)
			}
			delivered[e.Flow.ID] += e.CountDelta
		}
	}

	steps := 20 + rng.Intn(40)
	for i := 0; i < steps; i++ {
		now := h.clk.Now()
		switch rng.Intn(6) {
		case 0, 1: // add a flow
			id := fmt.Sprintf("f%03d", next)
			next++
			tm := now.Add(-time.Duration(rng.Int63n(int64(25 * time.Minute)))).UTC().Truncate(time.Millisecond)
			r := &rec{time: tm, count: 1 + rng.Intn(5), lastGrowth: now}
			flows[id] = r
			order = append(order, id)
			h.gw.Put(fakegw.NewFlow(id, tm, r.count))
		case 2: // grow a flow
			if len(order) == 0 {
				continue
			}
			id := order[rng.Intn(len(order))]
			r := flows[id]
			r.count += 1 + rng.Intn(3)
			r.lastGrowth = now
			h.gw.Put(fakegw.NewFlow(id, r.time, r.count))
		case 3: // advance and poll
			h.clk.Advance(time.Duration(10+rng.Intn(111)) * time.Second)
			pollNow()
		case 4: // output fails for a while
			failLeft = 1 + rng.Intn(25)
		case 5: // restart from the state file
			h.restart(sp)
		}
	}

	failLeft = 0
	h.clk.Advance(time.Minute)
	pollNow()
	pollNow()

	floor := h.p.st.Floor
	for id, r := range flows {
		if r.time.Before(floor) || r.time.Before(r.lastGrowth.Add(-watch)) {
			continue
		}
		if delivered[id] != r.count {
			fail("flow %s (time %s, last growth %s, floor %s): delivered %d, count %d",
				id, r.time.Format(time.RFC3339), r.lastGrowth.Format(time.RFC3339), floor.Format(time.RFC3339), delivered[id], r.count)
		}
	}
}
