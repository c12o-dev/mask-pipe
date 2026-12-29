package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// Without a digit in the unfinished word, nothing but the rule itself holds the
// value back.
func TestPausesNeverRevealAnXMLValueWithoutDigits(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, tmpl := range []string{
		`<add key="Password" value="<<{al:20}xYz>>"/>`,
		`<input type=password value=<<{al:20}xYz>> name=p>`,
		`<entry key="password"><<{al:20}xYz>></entry>`,
		`<entry key="password"><![CDATA[<<{al:20}xYz>>]]></entry>`,
		`<add key="Password" value="<<kingfisher>>"/>`,
		`<entry key="password"><<kingfisher>></entry>`,
		`<add key="Password"` + "\x1b[32m" + ` value="<<{al:20}xYz>>"/>`,
	} {
		for range 10 {
			line, start, end := patterns.Expand(tmpl, rng)
			for i := range line {
				out := redactIdle(t, e, line[:i], line[i:]+"\n")
				if l := leaks(out, line[start:end], 4); l != "" {
					t.Fatalf("pause at %d of %q shows %q:\n%s", i, line, l, out)
				}
			}
		}
	}
}

func TestCraftedTagsAreNotSlow(t *testing.T) {
	long := strings.Repeat("é", 1<<17)
	inputs := []string{`<a key="password" value="` + long + `1"/>`, `<a key="password">` + long + `1</a>`}
	for _, unit := range []string{
		`<a key="token"><![CDATA[`, `<a key="token" value='`, `<a key="token" `, `<a key=token>`, `<a `, `<a key=\"token\" value=\"a\\\"`, `key="token" value="a1"`,
	} {
		inputs = append(inputs, strings.Repeat(unit, 1<<18/len(unit)))
	}
	for _, in := range inputs {
		start := time.Now()
		redactIdle(t, New(defaults()), in[:len(in)/2], in[len(in)/2:])
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%.40q... takes %v", in, d)
		}
	}
}
