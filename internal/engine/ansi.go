package engine

import (
	"bytes"
	"regexp"
)

const esc = 0x1b

// escapeRe matches CSI, OSC (including hyperlinks) and two-byte escapes, and
// also one that the end of the input cuts short.
var (
	escapeRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_a-z=>78]|\[[0-?]*[ -/]*$|\][^\x07\x1b]*$|$)`)
	colorRe  = regexp.MustCompile(`\x1b\[[0-9;:]*m`)
)

// plainText removes terminal escapes so that a token coloured halfway through
// still matches. at[i] is the raw offset of plain[i], with one extra entry for
// the end. It returns raw itself and a nil map when there is nothing to strip.
func plainText(raw []byte) (plain []byte, at []int) {
	if bytes.IndexByte(raw, esc) < 0 {
		return raw, nil
	}
	plain = make([]byte, 0, len(raw))
	at = make([]int, 0, len(raw)+1)
	copyTo := func(from, to int) {
		for i := from; i < to; i++ {
			plain = append(plain, raw[i])
			at = append(at, i)
		}
	}
	prev := 0
	for _, m := range escapeRe.FindAllIndex(raw, -1) {
		copyTo(prev, m[0])
		prev = m[1]
	}
	copyTo(prev, len(raw))
	return plain, append(at, len(raw))
}

// rawSpan maps [start, end) of the plain text to raw offsets.
func rawSpan(at []int, start, end int) (int, int) {
	if at == nil || end <= start {
		return start, end
	}
	return at[start], at[end-1] + 1
}
