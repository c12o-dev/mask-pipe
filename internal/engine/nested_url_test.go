package engine

import (
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// A URL inside a URL is encoded once more each time, so what stands in front of
// a token reads %253D or %25253D.
func TestTokenInNestedURL(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, tmpl := range []string{
		"/login?next=%252Fa%253Fx%253D<<glpat-{url:20}>>%2526b",
		"/login?next=%25252Fa%25253F<<ghp_{an:36}>>%252526b",
		"a%252525252525253D<<ghp_{an:36}>>",
	} {
		line, start, end := patterns.Expand(tmpl, rng)
		for i := range line {
			out := redactIdle(t, e, line[:i], line[i:]+"\n")
			if l := leaks(out, line[start:end], 8); l != "" {
				t.Fatalf("pause at %d of %q shows %q:\n%s", i, line, l, out)
			}
		}
	}
	for _, line := range []string{
		"/a?x=253Dghp_{an:36}", "/a?x=%35253Dghp_{an:36}", "253Dghp_{an:36}", "53Dghp_{an:36}",
	} {
		line, _, _ = patterns.Expand(line, rng)
		if got := redact(t, e, line+"\n"); got != line+"\n" {
			t.Errorf("%q became %q", line, got)
		}
	}
}
