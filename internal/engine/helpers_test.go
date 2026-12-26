package engine

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

func newRand() *rand.Rand { return rand.New(rand.NewPCG(1, 2)) }

func defaults() Options { return Options{Rules: patterns.Builtins, PrivateKeys: true} }

func redact(t testing.TB, e *Engine, parts ...string) string {
	t.Helper()
	var out bytes.Buffer
	s := e.NewStream(&out)
	for _, p := range parts {
		if _, err := s.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// redactIdle is redact with a pause after every part.
func redactIdle(t testing.TB, e *Engine, parts ...string) string {
	t.Helper()
	var out bytes.Buffer
	s := e.NewStream(&out)
	for _, p := range parts {
		s.Write([]byte(p))
		if err := s.Idle(); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	return out.String()
}

// leaks returns a piece of secret at least n bytes long that shows in out.
func leaks(out, secret string, n int) string {
	n = min(n, len(secret))
	for i := 0; i+n <= len(secret); i++ {
		if strings.Contains(out, secret[i:i+n]) {
			return secret[i : i+n]
		}
	}
	return ""
}
