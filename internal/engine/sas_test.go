package engine

import (
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// Without a digit in the unfinished word, nothing but the rule itself holds the
// signature back. A colour code that programs write out is only recognised
// once it is complete.
func TestPausesNeverRevealASignatureWithoutDigits(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, tmpl := range []string{
		`SharedAccessSignature sr=x&sig=<<{al:43}%3D>>&se=1`,
		`sig\u003d<<{al:43}\u003d>>\u0026se=1`,
		`SharedAccessSignature sr=x&sig=<<{al:40}\e[0m{al:3}%3D>>&se=1`,
	} {
		for range 10 {
			line, start, end := patterns.Expand(tmpl, rng)
			for i := range line {
				out := redactIdle(t, e, line[:i], line[i:]+"\n")
				if l := leaks(out, line[start:end][:40], 4); l != "" {
					t.Fatalf("pause at %d of %q shows %q:\n%s", i, line, l, out)
				}
			}
		}
	}
}
