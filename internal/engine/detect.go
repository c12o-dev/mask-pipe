package engine

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// span is a range of a raw line to redact. rule indexes Detector.rules.
type span struct{ start, end, rule int }

// Detector finds secrets within a single line.
type Detector struct {
	rules     []patterns.Rule
	customs   []Custom // rules[firstCustom:][:len(customs)]
	keywords  *keywordSet
	always    []int // rules without keywords
	allowlist []*regexp.Regexp
	known     [][]byte

	pairs bool // the rule for labelled values is on, at rules[named]
	named int

	// customSpaces is set when a custom rule can match a space. Then no part
	// of an unfinished line is safe to show.
	customSpaces bool
}

// Fixed positions in Detector.rules.
const (
	knownRule = iota
	keyRule
	firstCustom
	dropped = -1 // redact without leaving a label
)

func newDetector(o Options) *Detector {
	d := &Detector{customs: o.Custom, allowlist: o.Allowlist, known: knownForms(o.KnownValues)}
	d.rules = []patterns.Rule{
		knownRule: {ID: patterns.KnownValueID},
		keyRule:   {ID: patterns.PrivateKeyID},
	}
	// Custom rules come first so that their name and replacement win when a
	// built-in rule matches the same text.
	for _, c := range o.Custom {
		d.rules = append(d.rules, patterns.Rule{ID: "custom:" + c.Name, Regex: c.Regex})
		d.customSpaces = d.customSpaces || canMatchBlank(c.Regex)
	}
	for _, r := range o.Rules {
		if r.ID == patterns.NamedSecretID {
			d.pairs, d.named = true, len(d.rules)
		}
		d.rules = append(d.rules, r)
	}
	words := make([][]string, len(d.rules))
	for i, r := range d.rules {
		words[i] = r.Keywords
		if len(r.Keywords) == 0 && i >= firstCustom {
			d.always = append(d.always, i)
		}
	}
	d.keywords = newKeywordSet(words)
	return d
}

// find appends to spans what must be redacted in raw, then merges and orders
// them. plain and at come from plainText(raw).
func (d *Detector) find(raw, plain []byte, at []int, spans []span) []span {
	spans = d.match(plain, at, spans)
	if at != nil {
		// Escapes can themselves carry text, such as hyperlink targets.
		spans = d.match(raw, nil, spans)
	}
	return merge(spans)
}

func (d *Detector) match(line []byte, at []int, spans []span) []span {
	emit := func(rule, start, end int) {
		if end <= start {
			return
		}
		for _, re := range d.allowlist {
			if re.Match(line[start:end]) {
				return
			}
		}
		s, e := rawSpan(at, start, end)
		spans = append(spans, span{s, e, rule})
	}

	for _, v := range d.known {
		for pos := 0; ; {
			i := indexFrom(line, v, pos)
			if i < 0 {
				break
			}
			s, e := rawSpan(at, i, i+len(v))
			spans = append(spans, span{s, e, knownRule})
			pos = i + 1
		}
	}

	found := make(bitset, d.keywords.words)
	hit := d.keywords.scan(line, found)
	for _, i := range d.always {
		found.set(i)
		hit = true
	}
	if !hit {
		return spans
	}
	for i := range d.rules {
		if !found.has(i) {
			continue
		}
		r := &d.rules[i]
		switch {
		case r.Find != nil:
			r.Find(line, func(s, e int) { emit(i, s, e) })
		case i < firstCustom+len(d.customs):
			// A user's regex keeps ordinary semantics, anchors included.
			for _, m := range r.Regex.FindAllIndex(line, -1) {
				emit(i, m[0], m[1])
			}
		default:
			d.matchRegex(r, line, at, func(s, e int) { emit(i, s, e) })
		}
	}
	return spans
}

// maxRejects bounds the work on a line made of countless near misses. Beyond
// it the word boundary is no longer required, so the line is redacted rather
// than searched again and again.
const maxRejects = 100

func (d *Detector) matchRegex(r *patterns.Rule, line []byte, at []int, emit func(int, int)) {
	rejects := 0
	for pos := 0; pos < len(line); {
		m := r.Regex.FindSubmatchIndex(line[pos:])
		if m == nil {
			return
		}
		from, start, end := pos+m[0], pos+m[2*r.Group], pos+m[2*r.Group+1]
		if rejects < maxRejects && (!r.MidWord && !startsWord(line, at, from) ||
			r.EndWord && end < len(line) && isWord(line[end])) {
			rejects += 1 + (m[1]-m[0])/1024
			pos = from + 1
			continue
		}
		emit(start, end)
		pos = max(end, from+1)
	}
}

// canMatchBlank reports whether re can match text that contains a space or tab.
func canMatchBlank(re *regexp.Regexp) bool {
	parsed, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return true
	}
	var walk func(*syntax.Regexp) bool
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return true
		case syntax.OpLiteral:
			return slices.Contains(r.Rune, ' ') || slices.Contains(r.Rune, '\t')
		case syntax.OpCharClass:
			for i := 0; i+1 < len(r.Rune); i += 2 {
				if r.Rune[i] <= ' ' && ' ' <= r.Rune[i+1] || r.Rune[i] <= '\t' && '\t' <= r.Rune[i+1] {
					return true
				}
			}
		}
		return slices.ContainsFunc(r.Sub, walk)
	}
	return walk(parsed)
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// startsWord reports whether a token may begin at line[i]. Text such as \n,
// ^I, %3D, \u003d or an escaped colour code ends in a letter or digit without
// being part of the word that follows. A URL inside a URL has %253D instead.
func startsWord(line []byte, at []int, i int) bool {
	if i == 0 || !isWord(line[i-1]) {
		return true
	}
	if at != nil && at[i] != at[i-1]+1 {
		return true
	}
	c := line[i-1]
	if i >= 2 && line[i-2] == '\\' && (c == 'n' || c == 'r' || c == 't') {
		return true
	}
	if i >= 2 && (line[i-2] == '\\' && strings.IndexByte("abfv", c) >= 0 || line[i-2] == '^' && (c >= 'A' && c <= 'Z' || c == '_')) {
		return true
	}
	for j := i - 1; j >= max(1, i-3) && line[j] >= '0' && line[j] <= '7'; j-- {
		if line[j-1] == '\\' {
			return true // octal, as strace writes \0 and \10
		}
	}
	if i >= 3 && isHex(c) && isHex(line[i-2]) {
		percent := i - 3
		for percent >= 2 && line[percent] == '5' && line[percent-1] == '2' {
			percent -= 2
		}
		if line[percent] == '%' || i >= 4 && line[i-4] == '\\' && line[i-3] == 'x' {
			return true
		}
		if i >= 6 && line[i-6] == '\\' && line[i-5] == 'u' {
			return true
		}
	}
	if c == 'm' {
		j := i - 2
		for j >= 0 && (line[j] >= '0' && line[j] <= '9' || line[j] == ';') {
			j--
		}
		return j >= 0 && line[j] == '['
	}
	return false
}

// merge sorts spans and joins overlapping ones. A joined span takes the name of
// the earliest rule in priority order.
func merge(spans []span) []span {
	if len(spans) < 2 {
		return spans
	}
	slices.SortFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	out := spans[:1]
	for _, s := range spans[1:] {
		last := &out[len(out)-1]
		if s.start < last.end {
			last.end = max(last.end, s.end)
			last.rule = min(last.rule, s.rule)
			continue
		}
		out = append(out, s)
	}
	return out
}
