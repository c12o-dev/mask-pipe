package engine

import (
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// strace writes control characters as in C, and "cat -A" writes a tab as ^I.
// Their last letter or digit is not part of the token that follows.
func TestTokenAfterWrittenOutControlCharacter(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, tmpl := range []string{
		`^I<<ghp_{an:36}>>$`,
		`name^I<<AKIA{b32:16}>>^I2026$`,
		`^M<<glpat-{url:20}>>`,
		`^_<<ghp_{an:36}>>`,
		`write(1, "\0<<ghp_{an:36}>>\0", 42) = 42`,
		`sendto(3, "\0\0\0\10<<AKIA{b32:16}>>\0", 25, 0) = 25`,
		`"\33<<ghp_{an:36}>>"`,
		`"\177<<ghp_{an:36}>>"`,
		`"\a<<ghp_{an:36}>>"`, `"\b<<ghp_{an:36}>>"`, `"\f<<ghp_{an:36}>>"`, `"\v<<ghp_{an:36}>>"`,
	} {
		line, start, end := patterns.Expand(tmpl, rng)
		for i := range line {
			out := redactIdle(t, e, line[:i], line[i:]+"\n")
			if l := leaks(out, line[start:end], 8); l != "" {
				t.Fatalf("pause at %d of %q shows %q:\n%s", i, line, l, out)
			}
		}
	}
	for _, tmpl := range []string{
		"Ighp_{an:36}", "^IXghp_{an:36}", "^ighp_{an:36}", "10ghp_{an:36}", `\1777ghp_{an:36}`, `\8ghp_{an:36}`, `\xghp_{an:36}`,
	} {
		line, _, _ := patterns.Expand(tmpl, rng)
		if got := redact(t, e, line+"\n"); got != line+"\n" {
			t.Errorf("%q became %q", line, got)
		}
	}
}
