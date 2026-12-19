package sink

import (
	"bytes"
	"context"
	"io"

	"github.com/faradayfan/unifi-flow-exporter/internal/flow"
)

type stdout struct{ w io.Writer }

// NewStdout returns a sink that writes one JSON line per flow to w.
func NewStdout(w io.Writer) Sink { return &stdout{w: w} }

func (s *stdout) Name() string { return "stdout" }

func (s *stdout) Write(_ context.Context, lines []flow.Line) error {
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l.JSON())
		buf.WriteByte('\n')
	}
	_, err := s.w.Write(buf.Bytes())
	return err
}
