package patterns

import (
	"math/rand/v2"
	"strconv"
	"strings"
)

var sampleClasses = map[string]string{
	"an":  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	"AN":  "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
	"lan": "abcdefghijklmnopqrstuvwxyz0123456789",
	"al":  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"hex": "0123456789abcdef",
	"HEX": "0123456789ABCDEF",
	"b32": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
	"b64": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
	"url": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
	"b58": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
	"d":   "0123456789",
}

// Expand turns an example template into a concrete line. "{an:36}" becomes 36
// random characters of class an, and "<<" and ">>" delimit the part that must
// be redacted. It returns the line and the secret's position, or -1, -1 when
// the template has no delimiters.
//
// Templates exist so that the source never contains a string shaped like a
// real key, which would trip secret scanners on this repository.
func Expand(tmpl string, rng *rand.Rand) (line string, start, end int) {
	var b strings.Builder
	start, end = -1, -1
	for i := 0; i < len(tmpl); {
		rest := tmpl[i:]
		switch {
		case strings.HasPrefix(rest, "<<"):
			start = b.Len()
			i += 2
			continue
		case strings.HasPrefix(rest, ">>"):
			end = b.Len()
			i += 2
			continue
		case rest[0] == '{':
			if close := strings.IndexByte(rest, '}'); close > 0 {
				class, count, ok := strings.Cut(rest[1:close], ":")
				chars, known := sampleClasses[class]
				n, err := strconv.Atoi(count)
				if ok && known && err == nil {
					for range n {
						b.WriteByte(chars[rng.IntN(len(chars))])
					}
					i += close + 1
					continue
				}
			}
		}
		b.WriteByte(rest[0])
		i++
	}
	return b.String(), start, end
}
