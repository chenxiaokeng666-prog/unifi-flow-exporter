// Package sink delivers output lines to stdout and Loki-compatible stores.
package sink

import (
	"context"
	"errors"
	"fmt"

	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
	"github.com/faradayfan/unifi-flow-exporter/internal/poller"
)

// Sink delivers lines. A nil error means every line was delivered.
type Sink interface {
	Name() string
	Write(ctx context.Context, lines []flow.Line) error
}

// ErrOutput marks an error caused by a sink failing.
var ErrOutput = errors.New("output failed")

// OutputRecorder receives output signals (implemented by metrics).
type OutputRecorder interface {
	OutputError(sink string)
	LinesWritten(sink string, n int)
	ObserveEvents(evs []poller.Event)
}

type pipeline struct {
	opt   flow.Options
	keep  func(poller.Event) bool
	rec   OutputRecorder
	sinks []Sink
}

// NewPipeline returns the poller.Emitter: it drops events keep rejects, maps
// the rest to lines, writes them to every sink, and after all sinks succeed
// calls rec.ObserveEvents with the kept events. keep may be nil. Any sink
// error is returned wrapped so that errors.Is(err, ErrOutput) is true. Sinks
// written before a failure may receive the same lines again on retry
// (at-least-once delivery).
func NewPipeline(o flow.Options, keep func(poller.Event) bool, rec OutputRecorder, sinks ...Sink) poller.Emitter {
	return &pipeline{opt: o, keep: keep, rec: rec, sinks: sinks}
}

func (p *pipeline) Emit(ctx context.Context, evs []poller.Event) error {
	kept := make([]poller.Event, 0, len(evs))
	lines := make([]flow.Line, 0, len(evs))
	for _, ev := range evs {
		if p.keep != nil && !p.keep(ev) {
			continue
		}
		kept = append(kept, ev)
		lines = append(lines, flow.Map(ev, p.opt))
	}
	if len(lines) == 0 {
		return nil
	}
	var errs []error
	for _, s := range p.sinks {
		if err := s.Write(ctx, lines); err != nil {
			p.rec.OutputError(s.Name())
			errs = append(errs, fmt.Errorf("%w: %s: %w", ErrOutput, s.Name(), err))
			continue
		}
		p.rec.LinesWritten(s.Name(), len(lines))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	p.rec.ObserveEvents(kept)
	return nil
}
