package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// MinKnownValue is the shortest value --secret-env accepts. Redacting a shorter
// one would hit unrelated text everywhere.
const MinKnownValue = 4

// knownForms lists the spellings under which a known value commonly appears.
func knownForms(values []string) [][]byte {
	var forms [][]byte
	add := func(s string) {
		if len(s) >= MinKnownValue {
			forms = append(forms, []byte(s))
		}
	}
	for _, v := range values {
		lines := strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' })
		for _, l := range lines {
			add(l)
		}
		for _, s := range append(lines, v) {
			if len(s) < MinKnownValue {
				continue
			}
			add(url.QueryEscape(s))
			add(url.PathEscape(s))
			if q, err := json.Marshal(s); err == nil {
				add(string(q[1 : len(q)-1]))
			}
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
				add(strings.TrimRight(enc.EncodeToString([]byte(s)), "="))
			}
		}
	}
	slices.SortFunc(forms, func(a, b []byte) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return bytes.Compare(a, b)
	})
	forms = slices.CompactFunc(forms, bytes.Equal)
	return slices.DeleteFunc(forms, func(f []byte) bool { return bytes.ContainsAny(f, "\r\n") })
}

func indexFrom(b, sub []byte, pos int) int {
	if pos > len(b) {
		return -1
	}
	if i := bytes.Index(b[pos:], sub); i >= 0 {
		return pos + i
	}
	return -1
}
