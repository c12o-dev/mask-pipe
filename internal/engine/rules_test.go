package engine

import (
	"hash/fnv"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

const samplesPerExample = 40

func spansOf(e *Engine, line string) []span {
	plain, at := plainText([]byte(line))
	return e.detector.find([]byte(line), plain, at, nil)
}

func TestRuleDeclarations(t *testing.T) {
	seen := map[string]bool{patterns.PrivateKeyID: true, patterns.KnownValueID: true}
	for _, r := range patterns.Builtins {
		if seen[r.ID] {
			t.Errorf("%s: duplicate ID", r.ID)
		}
		seen[r.ID] = true
		if (r.Regex == nil) == (r.Find == nil) {
			t.Errorf("%s: set exactly one of Regex and Find", r.ID)
		}
		if len(r.Keywords) == 0 || r.Name == "" || r.Source == "" || r.Verified == "" {
			t.Errorf("%s: Keywords, Name, Source and Verified are required", r.ID)
		}
		if len(r.Examples) < 5 || len(r.NonExamples) < 5 {
			t.Errorf("%s: %d examples and %d non-examples, want 5 of each", r.ID, len(r.Examples), len(r.NonExamples))
		}
		if r.Regex != nil && strings.ContainsAny(strings.NewReplacer(`\$`, "", "[^", "", `"'$`, "").Replace(r.Regex.String()), "^$") ||
			r.Regex != nil && strings.Contains(r.Regex.String(), `\b`) {
			t.Errorf("%s: regex uses an anchor; the engine resumes mid-line", r.ID)
		}
	}
}

func TestExamplesAreRedactedExactly(t *testing.T) {
	rng := newRand()
	for _, r := range patterns.Builtins {
		t.Run(r.ID, func(t *testing.T) {
			alone := New(Options{Rules: []patterns.Rule{r}})
			all := New(defaults())
			for _, tmpl := range r.Examples {
				for range samplesPerExample {
					line, start, end := patterns.Expand(tmpl, rng)
					if start < 0 || end <= start {
						t.Fatalf("example %q does not mark its secret with << >>", tmpl)
					}
					got := spansOf(alone, line)
					if len(got) != 1 || got[0].start != start || got[0].end != end {
						t.Fatalf("%q\n got %v\nwant [%d %d)", line, got, start, end)
					}
					covered := false
					for _, s := range spansOf(all, line) {
						covered = covered || s.start <= start && s.end >= end
					}
					if !covered {
						t.Fatalf("with all rules on, %q leaves part of the secret", line)
					}
				}
			}
		})
	}
}

func TestNonExamplesAreUntouched(t *testing.T) {
	rng := newRand()
	for _, r := range patterns.Builtins {
		alone := New(Options{Rules: []patterns.Rule{r}})
		for _, tmpl := range r.NonExamples {
			for range samplesPerExample {
				line, _, _ := patterns.Expand(tmpl, rng)
				if got := spansOf(alone, line); len(got) != 0 {
					t.Errorf("%s: redacts %q at %v", r.ID, line, got)
					break
				}
			}
		}
	}
}

// Every built-in example, with the input stopping at every possible byte for
// long enough that the unfinished line is shown.
func TestPausesNeverRevealASecret(t *testing.T) {
	e := New(defaults())
	for _, r := range patterns.Builtins {
		// Several values for each example, independent of the other rules.
		for i := range 3 * len(r.Examples) {
			tmpl := r.Examples[i/3]
			seed := fnv.New64()
			seed.Write([]byte(tmpl))
			line, start, end := patterns.Expand(tmpl, rand.New(rand.NewPCG(seed.Sum64(), uint64(i))))
			secret := line[start:end]
			body := secret
			if len(body) > 24 { // skip the public prefix that names the format
				body = body[len(body)-20:]
			}
			for i := 0; i <= len(line); i++ {
				out := redactIdle(t, e, line[:i], line[i:]+"\n")
				if l := leaks(out, body, 5); l != "" {
					t.Fatalf("%s: pause at %d of %q shows %q:\n%s", r.ID, i, line, l, out)
				}
			}
			var bytewise []string
			for i := range len(line) {
				bytewise = append(bytewise, line[i:i+1])
			}
			if l := leaks(redactIdle(t, e, bytewise...), body, 5); l != "" {
				t.Fatalf("%s: byte by byte, %q shows %q", r.ID, line, l)
			}
		}
	}
}
