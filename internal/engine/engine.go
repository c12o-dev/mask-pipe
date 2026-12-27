// Package engine redacts secrets from a byte stream.
//
// Data flows Stream -> Detector -> Display. A Stream cuts the input into lines
// and tracks private keys across them, a Detector finds secrets within one
// line, and the display code renders the replacement. The engine does no I/O
// besides writing to the given writer, so every behaviour can be tested by
// feeding it bytes. docs/specs/005-engine.md states its guarantees.
package engine

import (
	"io"
	"regexp"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// Options configures an Engine.
type Options struct {
	Rules       []patterns.Rule
	PrivateKeys bool
	Custom      []Custom
	Allowlist   []*regexp.Regexp
	KnownValues []string
	Display     Display
}

// Custom is a rule from the user's config.
type Custom struct {
	Name        string
	Regex       *regexp.Regexp
	Replacement string
	ShowTail    *int
}

// Engine is a compiled set of rules. It is safe for concurrent use; each
// stream carries its own state.
type Engine struct {
	detector    *Detector
	display     Display
	privateKeys bool

	maxLine int // see defaultMaxLine
	overlap int // see defaultOverlap
}

func New(o Options) *Engine {
	return &Engine{
		detector: newDetector(o), display: o.Display, privateKeys: o.PrivateKeys,
		maxLine: defaultMaxLine, overlap: defaultOverlap,
	}
}

// NewStream returns a Stream that writes redacted output to w.
func (e *Engine) NewStream(w io.Writer) *Stream { return &Stream{engine: e, w: w} }
