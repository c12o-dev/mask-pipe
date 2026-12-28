package engine

import (
	"bytes"
	"regexp"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// Private keys span lines, so they need state. The rule is to fail closed: from
// the BEGIN marker on, anything that could be key material is redacted, also if
// the key is cut short or the END marker never comes. Ordinary lines keep
// flowing and nothing is buffered. Lines vanish only where the shape of a key
// is certain; anything else that is redacted leaves a label. See ADR 0006.

var (
	keyBegin = regexp.MustCompile(`-----BEGIN(?:[ +]|%20)[A-Z0-9 +%]*PRIVATE(?:[ +]|%20)KEY(?:(?:[ +]|%20)BLOCK)?-----|---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----|Private-Lines: [0-9]+`)
	keyEnd   = regexp.MustCompile(`-----END(?:[ +]|%20)[A-Z0-9 +%]*PRIVATE(?:[ +]|%20)KEY(?:(?:[ +]|%20)BLOCK)?-----|---- END SSH2 ENCRYPTED PRIVATE KEY ----|Private-MAC: `)
	// Another block starting means the END marker was lost.
	otherBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----`)
	keyHeader  = regexp.MustCompile(`^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Subject|x-[a-z-]+): `)

	// A run is unbroken base64, with "/" possibly escaped as in PHP's JSON or
	// percent-encoded. Between the runs of a key on one line stand line breaks,
	// also written as \n, or the quotes and commas of a list.
	runPattern = `(?:[A-Za-z0-9+/=]|\\+/|%2[BFbf]|%3[Dd])`
	keyRun     = regexp.MustCompile(runPattern + `+`)
	runBreak   = regexp.MustCompile(`^(?:\s|\\+[nrt]|%0[AaDd]|["',\[])+`)
	firstRun   = regexp.MustCompile(`^` + runPattern + `+`)
)

const (
	// longRun is a length that ordinary words and paths rarely reach.
	// Anything this long after a marker is material wherever it stands.
	longRun = 40
	// shortRun is the least that counts as a line of an oddly wrapped key.
	shortRun = 16

	// Ordinary lines tolerated before deciding that the marker was only a
	// mention, or that a key without an END marker is over.
	graceMention = 8
	graceKey     = 200
)

type keyState struct {
	active bool
	began  bool   // material has been seen, so the marker was no mere mention
	other  int    // ordinary lines since the last material
	prefix int    // width of what precedes the material, such as "web-1 | "
	tail   string // start of what follows it, such as `\n","stream":`
	width  int    // length of the key's lines; 0 before the first
	last   bool   // a shorter line has ended the key

	sure    bool // a line looked like key material and not like, say, a path
	encoded bool // the first line of a wrapped base64 encoding was just seen
}

// begin opens a key at a marker. The first inline bytes of tail, what follows
// the marker on its line, may be material. A path or a word may stand there too.
func (k *keyState) begin(prefix, inline int, tail []byte) {
	began := inline >= shortRun && hasAllClasses(tail[:inline])
	*k = keyState{active: true, began: began, prefix: prefix, tail: tailOf(tail)}
}

// beginEncoded recognises the first line of "base64 key.pem", which wraps its
// output. An encoding on a single line is longer and needs no state.
func (k *keyState) beginEncoded(plain []byte) {
	if !bytes.Contains(plain, []byte("LS0tLS1CRUdJTi")) {
		return
	}
	patterns.FindEncodedPrivateKey(plain, func(start, end int) {
		if n := end - start; n >= 60 && n <= 200 && n%4 == 0 && end == len(bytes.TrimRight(plain, decoration)) {
			*k = keyState{active: true, began: true, prefix: start, width: n, sure: true, encoded: true}
		}
	})
}

func tailOf(b []byte) string {
	b = bytes.TrimLeft(b, " \t")
	return string(b[:min(3, len(b))])
}

// decoration is what surrounds a key line in source code, lists and quotes.
const decoration = " \t\r\"',;\\`"

// body looks for key material in a line that follows a marker. It reports
// whole when the line is nothing but the expected next piece of the key, which
// can then vanish. Otherwise it returns the runs to redact.
func (k *keyState) body(plain []byte) (runs [][2]int, whole bool) {
	trimmed := bytes.TrimRight(plain, decoration)
	if bytes.HasSuffix(trimmed, []byte(" +")) { // string concatenation
		trimmed = bytes.TrimRight(trimmed, " +"+decoration)
	}
	for _, s := range []string{`\n`, `\r`} {
		trimmed = bytes.TrimSuffix(trimmed, []byte(s))
	}

	found := false
	for _, m := range keyRun.FindAllIndex(plain, -1) {
		start, end := m[0], min(m[1], len(trimmed))
		n := end - start
		if n <= 0 {
			continue
		}
		if isHash(plain[start:m[1]]) {
			continue
		}
		if n < longRun && isAssignment(plain[start:end]) {
			continue
		}
		if lead := bytes.TrimLeft(trimmed[:start], " \t\"'`+-|>#*"); len(lead) == 0 && end == len(trimmed) {
			// The line holds nothing else.
			fits := k.width >= shortRun && !k.last && n <= k.width
			expected := n >= longRun || fits && start == k.prefix
			if !expected && !fits && k.width > 0 && n < shortRun {
				break // the last line has been, or this never was a key
			}
			k.sure = k.sure || hasAllClasses(plain[start:end])
			k.next(start, n, nil)
			if expected && k.sure && certain(plain[start:end]) {
				return nil, true
			}
			return [][2]int{{start, end}}, false
		}
		// Line numbers and timestamps in front of the key can change width.
		if drift := start - k.prefix; end == len(trimmed) && !k.last && k.width >= longRun &&
			(n == k.width || n < k.width && n >= shortRun && drift >= -12 && drift <= 12 || n < k.width && (drift == 1 || drift == -1)) {
			k.prefix = start
		}
		inPlace := start == k.prefix && !k.last &&
			(end == len(trimmed) || k.tail != "" && tailOf(plain[m[1]:]) == k.tail)
		if inPlace && k.sure && end == len(trimmed) && k.width >= shortRun && n <= k.width {
			k.next(start, n, nil)
			if n >= longRun && certain(plain[start:end]) {
				return nil, true
			}
			// What stands in front may be a piece of the key as well.
			return [][2]int{{0, end}}, false
		}
		if n >= longRun || inPlace {
			runs = append(runs, [2]int{start, m[1]})
			if !found && (inPlace || k.width < longRun || k.last || start == k.prefix) {
				k.next(start, n, plain[m[1]:])
				found = true
			}
		}
	}
	if !found && len(bytes.TrimSpace(plain)) > 0 {
		k.miss()
	}
	return runs, false
}

// isHash reports whether v is a hexadecimal digest, such as a commit. A line
// of base64 consists of these characters once in 10^19.
func isHash(v []byte) bool {
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(v) >= 32
}

// isAssignment reports whether v is a setting such as status=ok. In base64
// nothing follows a "=" but another one. Quoted-printable text writes characters
// of a key as =3D, and a mixed part could be a piece of a key behind a name.
func isAssignment(v []byte) bool {
	parts := bytes.Split(v, []byte("="))
	for i, p := range parts {
		if len(p) == 0 || len(p) >= 8 && hasAllClasses(p) || i > 0 && quotedPrintable.Match(p) {
			return false
		}
	}
	return len(parts) > 1
}

var quotedPrintable = regexp.MustCompile(`^(?:3D|2B|2F)`)

// certain reports whether v, alone on its line, looks so much like key material
// that the line may vanish without a label. "Success" and "README" could be the
// end of a key just as well as the output that follows one that was cut.
func certain(v []byte) bool {
	body := bytes.TrimRight(v, "=")
	switch pad := len(v) - len(body); {
	case len(body) == 0 || pad > 2:
		return false // a ruler
	case pad == 2:
		return true
	default:
		return hasAllClasses(v) && (pad == 1 || len(v) >= shortRun)
	}
}

func hasAllClasses(v []byte) bool {
	return bytes.ContainsAny(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && bytes.ContainsAny(v, "abcdefghijklmnopqrstuvwxyz") && bytes.ContainsAny(v, "0123456789")
}

// next records a line of the key.
func (k *keyState) next(prefix, n int, tail []byte) {
	k.last = n < k.width
	k.width = max(n, k.width)
	k.prefix, k.other, k.began = prefix, 0, true
	if tail != nil {
		k.tail = tailOf(tail)
	}
}

func (k *keyState) miss() {
	k.other++
	if k.other >= graceKey || !k.began && k.other >= graceMention {
		*k = keyState{}
	}
}

// inlineBody returns how much of rest, the text after a marker, is key
// material on the same line.
func inlineBody(rest []byte) int {
	end := 0
	for pos := 0; ; {
		gap := runBreak.Find(rest[pos:])
		pos += len(gap)
		n := len(firstRun.Find(rest[pos:]))
		if n == 0 {
			return end
		}
		// A short run may be an ordinary word. It is material if it follows
		// the marker or a written-out line break directly, or ends the line.
		if n < shortRun && bytes.ContainsAny(gap, " \t\"',[") && len(bytes.TrimLeft(rest[pos+n:], decoration)) > 0 {
			return end
		}
		pos += n
		end = pos
	}
}

// edits finds key material in one line. whole means that the entire line is
// material and disappears together with its line break.
func (k *keyState) edits(plain []byte, at []int) (spans []span, whole bool) {
	if !k.active {
		k.beginEncoded(plain)
	}
	if !k.active && !bytes.Contains(plain, []byte("BEGIN")) && !bytes.Contains(plain, []byte("Private-Lines")) {
		return nil, false
	}
	if k.active && k.encoded {
		k.encoded = false
		return nil, false // the first line is redacted by its own rule
	}
	add := func(start, end, rule int) {
		s, e := rawSpan(at, start, end)
		spans = append(spans, span{s, e, rule})
	}
	pos := 0
	if k.active {
		if m := keyEnd.FindIndex(plain); m != nil && !beginsBefore(plain, m[0]) {
			*k = keyState{}
			if len(bytes.Trim(plain[m[1]:], decoration+"+")) == 0 {
				return nil, true
			}
			if tailOnly := bytes.TrimSpace(plain[:m[0]]); len(tailOnly) == 0 {
				add(m[0], m[1], dropped)
			} else {
				add(m[0]-len(lastRun(plain[:m[0]])), m[1], keyRule)
			}
			pos = m[1]
		} else if otherBegin.Match(plain) {
			*k = keyState{}
		} else if k.width == 0 && keyHeader.Match(bytes.TrimSpace(plain)) {
			k.miss()
			return nil, true
		} else {
			runs, whole := k.body(plain)
			for _, r := range runs {
				add(r[0], r[1], keyRule)
			}
			return spans, whole
		}
	}
	mayEnd := true // looking for END once is enough when there is none
	for pos < len(plain) {
		m := keyBegin.FindIndex(plain[pos:])
		if m == nil {
			break
		}
		start, end := pos+m[0], pos+m[1]
		var n []int
		if mayEnd {
			n = keyEnd.FindIndex(plain[end:])
			mayEnd = n != nil
		}
		if n != nil {
			end += n[1]
			*k = keyState{}
		} else {
			tail := plain[end:]
			inline := inlineBody(tail)
			end += inline
			k.begin(start, inline, tail)
		}
		add(start, end, keyRule)
		pos = end
	}
	return spans, false
}

// lastRun returns the base64 that ends b, such as a body joined to its marker.
func lastRun(b []byte) []byte {
	i := len(b)
	for i > 0 && isKeyChar(b[i-1]) {
		i--
	}
	return b[i:]
}

func isKeyChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

func beginsBefore(plain []byte, end int) bool {
	m := keyBegin.FindIndex(plain)
	return m != nil && m[0] < end
}
