package engine

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

func TestOrdinaryOutputIsUntouched(t *testing.T) {
	data, err := os.ReadFile("testdata/ordinary_output.txt")
	if err != nil {
		t.Fatal(err)
	}
	e := New(defaults())
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for n := 1; sc.Scan(); n++ {
		if got := redact(t, e, sc.Text()); got != sc.Text() {
			t.Errorf("line %d\n got %q\nwant %q", n, got, sc.Text())
		}
	}
	if got := redact(t, e, string(data)); got != string(data) {
		t.Error("the file as a whole is changed")
	}
}

// The Go source tree is a large text that is present wherever tests run. The
// limit is on lines per million, so it holds across Go versions. Many of the
// hits are genuine credentials in the tests of net/http and crypto.
func TestFalsePositivesOnGoSource(t *testing.T) {
	if testing.Short() {
		t.Skip("reads the whole Go source tree")
	}
	const maxPerMillion = 40
	root := filepath.Join(runtime.GOROOT(), "src")
	e := New(defaults())
	lines, hits := 0, 0
	var examples []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		n := strings.Count(string(data), "\n")
		lines += n
		var out strings.Builder
		s := e.NewStream(&out)
		s.Write(data)
		s.Close()
		if s.Redactions() == 0 {
			return nil
		}
		for l := range strings.Lines(out.String()) {
			if strings.Contains(l, "[REDACTED:") {
				hits++
				rel, _ := filepath.Rel(root, path)
				examples = append(examples, rel+": "+strings.TrimSpace(l))
			}
		}
		return nil
	})
	if err != nil || lines < 100_000 {
		t.Skipf("no Go source tree to read (%d lines, %v)", lines, err)
	}
	rate := float64(hits) * 1e6 / float64(lines)
	t.Logf("%d of %d lines changed, %.0f per million", hits, lines, rate)
	if rate > maxPerMillion {
		t.Errorf("limit is %d per million:\n%s", maxPerMillion, strings.Join(examples, "\n"))
	}
}

// TestMustRedact replays every line that was ever promised to be redacted.
func TestMustRedact(t *testing.T) {
	data, err := os.ReadFile("testdata/must_redact.txt")
	if err != nil {
		t.Fatal(err)
	}
	rng := newRand()
	e := New(defaults())
	n := 0
	for tmpl := range strings.Lines(string(data)) {
		tmpl = strings.TrimSuffix(tmpl, "\n")
		if tmpl == "" || strings.HasPrefix(tmpl, "# ") {
			continue
		}
		n++
		line, start, end := patterns.Expand(tmpl, rng)
		if start < 0 || end <= start {
			t.Errorf("%q does not mark its secret", tmpl)
			continue
		}
		covered := slices.ContainsFunc(spansOf(e, line), func(s span) bool { return s.start <= start && s.end >= end })
		if !covered {
			t.Errorf("shows a secret: %q", line)
		}
	}
	if n < 400 {
		t.Errorf("only %d lines; was the file truncated?", n)
	}
}

// Passwords as generators make them, in the layouts that show them unquoted.
// Some look like code and stay visible; this keeps their number small.
func TestGeneratedPasswords(t *testing.T) {
	const letters = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const perLayout = 3000
	rng := newRand()
	for symbols, maxShown := range map[string]int{"!@#$%^&*": 30, "!@#$%^&*()-_=+[]{}|;:,.<>?/~": 210} {
		for _, layout := range []string{"password: %s", "spring.datasource.password=%s", "  MYSQL_ROOT_PASSWORD: %s"} {
			var in, out strings.Builder
			var passwords []string
			for range perLayout {
				var p []byte
				for range 20 {
					from := letters
					if rng.IntN(5) == 0 {
						from = symbols
					}
					p = append(p, from[rng.IntN(len(from))])
				}
				passwords = append(passwords, string(p))
				fmt.Fprintf(&in, layout+"\n", p)
			}
			out.WriteString(redact(t, New(defaults()), in.String()))
			shown := 0
			for i, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
				if leaks(line, passwords[i], 6) != "" {
					shown++
				}
			}
			t.Logf("%s with %s: %d of %d shown", layout, symbols, shown, perLayout)
			if shown > maxShown {
				t.Errorf("%s with %s: %d of %d shown, limit %d", layout, symbols, shown, perLayout, maxShown)
			}
		}
	}
}
