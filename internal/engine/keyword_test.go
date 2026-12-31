package engine

import (
	"strings"
	"testing"
)

// A label inside the string behind a keyword is found on its own. The keyword
// must not hide it.
func TestLabelWithinValueOfKeyword(t *testing.T) {
	e := New(defaults())
	for _, in := range []string{":password \"--password kingfisher7\"x\n", "{:password \"plain text --password kingfisher7\"}\n"} {
		if got := redact(t, e, in); strings.Contains(got, "kingfisher7") {
			t.Errorf("%q shows %q", in, got)
		}
	}
}
