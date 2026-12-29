package engine

import (
	"bytes"
	"io"
	"regexp"

	"github.com/c12o-dev/mask-pipe/patterns"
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
	// namedAbove is set when the previous line named a secret whose value
	// follows on this one, as in a Kubernetes env list or in .netrc.
	namedAbove bool
	checked    int // length of buf at the last Idle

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
		s.reset()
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
	s.reset()
}

// reset empties the line buffer.
func (s *Stream) reset() { s.buf, s.sent, s.checked = s.buf[:0], 0, 0 }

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
	if s.engine.detector.pairs {
		if s.namedAbove {
			from, to := patterns.ValueField(plain)
			if to <= from {
				from, to = patterns.NetrcPassword(plain)
			}
			if to > from {
				from, to = rawSpan(at, from, to)
				spans = append(spans, span{from, to, s.engine.detector.named})
			}
		}
		keep := patterns.AnnouncesSecret(plain) || s.namedAbove && patterns.KeepsAnnouncement(plain)
		s.namedAbove = patterns.NamesSecret(plain)
		if keep {
			s.namedAbove = true
		}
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
		s.out = append(s.out, s.engine.detector.replacement(sp, s.buf, max(sp.start, pos), s.engine.display)...)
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
		s.reset()
		s.skipRun = true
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
		s.reset()
		s.skipRun = true
		return
	}
	keep := min(context, s.sent)
	s.buf = append(s.buf[:0], s.buf[s.sent-keep:]...)
	s.sent, s.checked = keep, 0
}

// Idle shows as much of an unfinished line as is safe. Callers use it when no
// input has arrived for a moment, so that prompts and progress appear.
func (s *Stream) Idle() error {
	if len(s.buf) == s.checked || s.key.active || s.engine.detector.customSpaces {
		return nil
	}
	s.checked = len(s.buf)
	plain, at := plainText(s.buf)
	if s.namedAbove && (at != nil || patterns.MayBeValue(plain)) {
		return nil
	}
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
	word := bytes.LastIndexAny(line, " \t") + 1 // start of the unfinished word
	// "--password VALUE" and "set -gx PASSWORD VALUE" have no separator.
	spaced := bytes.Contains(line, []byte("--")) || bytes.Contains(line, []byte("set"))
	if len(e.detector.customs) > 0 {
		hold = word
	}
	for _, r := range e.detector.rules[firstCustom+len(e.detector.customs):] {
		if r.Hold != nil {
			hold = min(hold, r.Hold(line))
			continue
		}
		for _, w := range r.Keywords {
			w := lowerASCII([]byte(w))
			switch {
			case !r.Context:
				if bytes.Contains(low[word:], w) {
					hold = min(hold, word)
				}
			case r.SpaceSep:
				if i := bytes.Index(low, w); i >= 0 {
					hold = min(hold, afterLabel(line, i+len(w), true))
				}
			default:
				for i := bytes.Index(low, w); i >= 0; i = indexFrom(low, w, i+1) {
					if v := afterLabel(line, i+len(w), spaced); v >= 0 {
						hold = min(hold, v)
						break
					}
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
	if w := line[word:]; len(w) >= 6 && bytes.ContainsAny(w, "0123456789") {
		hold = min(hold, word)
	}
	return hold
}

// listGap leads from a label to its value in ["--password","..."].
var listGap = regexp.MustCompile(`^[\w\-]*\\?["'],\s*\\?["']`)

// keyNumber is what stands behind the label in "Unseal Key 1: ...".
var keyNumber = regexp.MustCompile("^( [0-9]{1,2})\\\\?[\"'`\\]]?[ \t]*[:=|]")

// afterLabel returns where the value behind a label begins, given a position
// within the label, or len(line) if it has not arrived. Without spaceSep it
// returns -1 when the label is followed by a space and then by no separator,
// because then it is only a word.
func afterLabel(line []byte, i int, spaceSep bool) int {
	const separators = ":=>|"
	if m := listGap.FindIndex(line[i:]); m != nil {
		return i + m[1]
	}
	if m := keyNumber.FindSubmatchIndex(line[i:]); m != nil {
		i += m[3]
	}
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && bytes.IndexByte([]byte(separators), line[i]) < 0 {
		i++
	}
	sep := bytes.IndexByte([]byte(separators), line[i-1]) >= 0
	for i < len(line) && bytes.IndexByte([]byte(separators+" \t"), line[i]) >= 0 {
		sep = sep || line[i] != ' ' && line[i] != '\t'
		i++
	}
	if i < len(line) && !sep && !spaceSep {
		return -1
	}
	return i
}
