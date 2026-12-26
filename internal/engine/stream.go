package engine

import (
	"bytes"
	"io"
)

const (
	// defaultMaxLine bounds memory for input without line breaks.
	defaultMaxLine = 1 << 20
	// defaultOverlap is how much of an overlong line is kept to complete a secret
	// that is still arriving.
	defaultOverlap = 64 << 10
	// context is kept in front of that so labels and word boundaries are seen.
	context = 256
)

// Stream redacts one byte stream. The output does not depend on how the input
// is divided into Write calls.
type Stream struct {
	engine *Engine
	w      io.Writer
	out    []byte

	buf  []byte // the current line, including what was already sent
	sent int    // how much of buf has been written out
	key  keyState

	afterCR bool // the last line break was a carriage return
	dropped bool // the last line disappeared, line break included
	skipRun bool // drop input until the oversized value being skipped ends

	redactions int
}

// Redactions counts the secrets removed so far.
func (s *Stream) Redactions() int { return s.redactions }

func (s *Stream) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if s.skipRun {
			i := bytes.IndexAny(p, " \t\r\n\"'")
			if i < 0 {
				break
			}
			p, s.skipRun = p[i:], false
		}
		line := p
		brk := bytes.IndexByte(p, '\n')
		if brk >= 0 {
			line = p[:brk]
		}
		if cr := bytes.IndexByte(line, '\r'); cr >= 0 {
			brk, line = cr, line[:cr]
		}
		if room := s.engine.maxLine - len(s.buf); len(line) >= room {
			s.buf = append(s.buf, line[:room]...)
			p = p[room:]
			s.cutLine()
			continue
		}
		s.buf = append(s.buf, line...)
		if brk < 0 {
			break
		}
		s.endLine(p[brk])
		p = p[brk+1:]
	}
	return n, s.flush()
}

// Close processes an unterminated last line.
func (s *Stream) Close() error {
	if len(s.buf) > 0 {
		s.line()
		s.buf, s.sent = s.buf[:0], 0
	}
	return s.flush()
}

func (s *Stream) flush() error {
	if len(s.out) == 0 {
		return nil
	}
	_, err := s.w.Write(s.out)
	s.out = s.out[:0]
	return err
}

func (s *Stream) endLine(brk byte) {
	switch {
	case len(s.buf) > 0:
		s.dropped = s.line()
	case brk == '\n' && s.afterCR:
		// Second half of CRLF: it shares the fate of the first.
	default:
		s.dropped = false
	}
	if !s.dropped {
		s.out = append(s.out, brk)
	}
	s.afterCR = brk == '\r'
	s.buf, s.sent = s.buf[:0], 0
}

// line emits what is left of a complete line. It reports whether the line was
// key material and vanished altogether.
func (s *Stream) line() (vanished bool) {
	plain, at := plainText(s.buf)
	spans, whole := s.keySpans(&s.key, plain, at)
	if whole {
		if !s.engine.display.DryRun {
			return true
		}
		spans = []span{{0, len(s.buf), keyRule}}
	}
	s.emit(s.engine.detector.find(s.buf, plain, at, spans), len(s.buf))
	return false
}

func (s *Stream) keySpans(k *keyState, plain []byte, at []int) ([]span, bool) {
	if !s.engine.privateKeys {
		return nil, false
	}
	return k.edits(plain, at)
}

// emit writes buf[sent:to] with spans replaced. Spans must be merged.
func (s *Stream) emit(spans []span, to int) {
	pos := s.sent
	for _, sp := range spans {
		if sp.end <= pos {
			continue
		}
		if sp.start >= to {
			break
		}
		if sp.start > pos {
			s.out = append(s.out, s.buf[pos:sp.start]...)
		}
		s.out = append(s.out, s.engine.detector.render(sp.rule, s.buf[max(sp.start, pos):sp.end], s.engine.display)...)
		s.redactions++
		pos = sp.end
	}
	if pos < to {
		s.out = append(s.out, s.buf[pos:to]...)
		pos = to
	}
	s.sent = pos
}

// cutLine makes room when a line reaches maxLine. It emits the front and keeps
// the end, where a secret might still be growing. A secret across the cut is
// emitted as a whole, and one that fills the whole end is skipped as it comes.
func (s *Stream) cutLine() {
	plain, at := plainText(s.buf)
	key := s.key
	spans, whole := s.keySpans(&key, plain, at)
	if whole {
		s.key = key
		s.buf, s.sent, s.skipRun = s.buf[:0], 0, true
		return
	}
	keySpans := spans
	spans = s.engine.detector.find(s.buf, plain, at, spans)
	cut := len(s.buf) - s.engine.overlap
	for _, sp := range keySpans {
		if sp.start < cut {
			s.key = key
		}
	}
	s.emit(spans, cut)
	if s.sent == len(s.buf) {
		s.buf, s.sent, s.skipRun = s.buf[:0], 0, true
		return
	}
	keep := min(context, s.sent)
	s.buf = append(s.buf[:0], s.buf[s.sent-keep:]...)
	s.sent = keep
}

// Idle shows as much of an unfinished line as is safe. Callers use it when no
// input has arrived for a moment, so that prompts and progress appear.
func (s *Stream) Idle() error {
	if s.sent == len(s.buf) || s.key.active || len(s.engine.detector.customs) > 0 {
		return nil // a custom regex may match anything that is still to come
	}
	plain, at := plainText(s.buf)
	hold := s.engine.holdFrom(plain)
	if at != nil {
		// Like find, look at the raw text too: an escape may swallow a letter.
		hold = min(at[hold], s.engine.holdFrom(s.buf))
	}
	spans := s.engine.detector.find(s.buf, plain, at, nil)
	for _, sp := range spans {
		if sp.start < hold && sp.end > hold {
			hold = sp.start
		}
	}
	if hold > s.sent {
		s.emit(spans, hold)
	}
	return s.flush()
}

// holdFrom returns where the part of an unfinished line begins that might turn
// out to be, or to contain, a secret.
func (e *Engine) holdFrom(line []byte) int {
	hold := len(line)
	low := lowerASCII(line)
	for i, r := range e.detector.rules {
		if i < firstRule {
			continue
		}
		for _, w := range r.Keywords {
			w := lowerASCII([]byte(w))
			for pos := 0; ; {
				at := indexFrom(low, w, pos)
				if at < 0 {
					break
				}
				pos = at + 1
				if r.Context {
					if v := valueAfter(line, at+len(w)); v < len(line) {
						hold = min(hold, v)
					}
				} else if bytes.IndexAny(line[at:], " \t") < 0 {
					hold = min(hold, bytes.LastIndexAny(line[:at], " \t")+1)
				}
			}
		}
	}
	if e.privateKeys {
		for _, w := range []string{"-----BEGIN", "---- BEGIN", "Private-Lines"} {
			if i := bytes.Index(line, []byte(w)); i >= 0 {
				hold = min(hold, i)
			}
		}
	}
	for _, v := range e.detector.known {
		for n := min(len(v)-1, len(line)); n > 0; n-- {
			if bytes.HasSuffix(line, v[:n]) {
				hold = min(hold, len(line)-n)
				break
			}
		}
	}
	// Some formats start with a random part and reveal themselves only later.
	last := bytes.LastIndexAny(line, " \t") + 1
	if w := line[last:]; len(w) >= 8 && bytes.ContainsAny(w, "0123456789") {
		hold = min(hold, last)
	}
	return hold
}

// valueAfter skips the rest of a label and its separators.
func valueAfter(line []byte, i int) int {
	isSep := func(c byte) bool { return c == ' ' || c == '\t' || c == ':' || c == '=' }
	for i < len(line) && !isSep(line[i]) {
		i++
	}
	for i < len(line) && (isSep(line[i]) || line[i] == '>') {
		i++
	}
	return i
}
