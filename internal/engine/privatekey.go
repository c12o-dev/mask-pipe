package engine

import (
	"bytes"
	"regexp"
)

// Private keys span lines, so they need state. The rule is to fail closed: from
// the BEGIN marker on, anything that could be key material is dropped, and it
// stays dropped if the key is cut short or the END marker never comes. Ordinary
// lines keep flowing, so nothing is buffered and a stray mention of a marker
// costs nothing. See ADR 0006.

var (
	keyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----|Private-Lines: [0-9]+`)
	keyEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|---- END SSH2 ENCRYPTED PRIVATE KEY ----|Private-MAC: `)
	// Another block starting means the END marker was lost.
	otherBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----`)
	keyHeader  = regexp.MustCompile(`^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Subject|x-[a-z-]+): `)
	// Key material written on one line with escaped line breaks.
	inlineBody = regexp.MustCompile(`^(?:[A-Za-z0-9+/=\s]|\\+[nrt])*`)
	inlineHint = regexp.MustCompile(`^(?:\\+[nrt]|[A-Za-z0-9+/=])|^\s*[A-Za-z0-9+/=]+\s*$|[A-Za-z0-9+/=]{16}`)
)

const (
	longRun = 40 // a run this long after a marker is material whatever precedes it

	// Ordinary lines tolerated before deciding that the marker was only a
	// mention, or that a key without an END marker is over.
	graceMention = 8
	graceKey     = 200
)

type keyState struct {
	active bool
	seen   bool // some key material has followed the marker
	other  int  // ordinary lines since the last material
	prefix int  // width of what precedes the material, such as "web-1 | "
}

func (k *keyState) begin(prefix int) { *k = keyState{active: true, prefix: prefix} }

// isBody reports whether a whole line is key material, given that a marker came
// before it, and updates the state.
func (k *keyState) isBody(plain []byte) bool {
	trimmed := bytes.TrimRight(plain, " \t\r\"',;\\`")
	if bytes.HasSuffix(trimmed, []byte(" +")) { // string concatenation
		trimmed = bytes.TrimRight(trimmed, " +\t\"',\\`")
	}
	for _, s := range []string{`\n`, `\r`} {
		trimmed = bytes.TrimSuffix(trimmed, []byte(s))
	}
	start := len(trimmed)
	for start > 0 && isKeyChar(trimmed[start-1]) {
		start--
	}
	run := len(trimmed) - start
	if run == 0 {
		if bytes.IndexFunc(plain, func(r rune) bool { return r > ' ' }) >= 0 {
			k.miss()
		}
		return false
	}
	lead := bytes.Trim(trimmed[:start], " \t\"'`+-|>#*")
	if len(lead) == 0 || run >= longRun || start == k.prefix {
		k.seen, k.other, k.prefix = true, 0, start
		return true
	}
	k.miss()
	return false
}

func (k *keyState) miss() {
	k.other++
	if k.other >= graceKey || !k.seen && k.other >= graceMention {
		*k = keyState{}
	}
}

func isKeyChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// keyEdits finds key material in one line. whole means that the entire line is
// material and disappears together with its line break.
func (k *keyState) edits(plain []byte, at []int) (spans []span, whole bool) {
	if !k.active && !bytes.Contains(plain, []byte("BEGIN ")) && !bytes.Contains(plain, []byte("Private-Lines")) {
		return nil, false
	}
	pos := 0
	if k.active {
		if m := keyEnd.FindIndex(plain); m != nil && !beginsBefore(plain, m[0]) {
			*k = keyState{}
			if len(bytes.Trim(plain[m[1]:], " \t\r\"',;+\\`")) == 0 {
				return nil, true
			}
			s, e := rawSpan(at, 0, m[1])
			spans = append(spans, span{s, e, dropped})
			pos = m[1]
		} else if otherBegin.Match(plain) {
			*k = keyState{}
		} else if keyHeader.Match(bytes.TrimSpace(plain)) {
			k.miss()
			return nil, true
		} else {
			return nil, k.isBody(plain)
		}
	}
	for pos < len(plain) {
		m := keyBegin.FindIndex(plain[pos:])
		if m == nil {
			break
		}
		start, end := pos+m[0], pos+m[1]
		rest := plain[end:]
		if n := keyEnd.FindIndex(rest); n != nil {
			end += n[1]
		} else {
			if inlineHint.Match(rest) {
				end += len(inlineBody.Find(rest))
			}
			k.begin(start)
		}
		s, e := rawSpan(at, start, end)
		spans = append(spans, span{s, e, keyRule})
		pos = end
	}
	return spans, false
}

func beginsBefore(plain []byte, end int) bool {
	m := keyBegin.FindIndex(plain)
	return m != nil && m[0] < end
}
