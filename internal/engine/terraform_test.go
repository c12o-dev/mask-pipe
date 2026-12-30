package engine

import (
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// A plan shows the old value too. That one is often empty or a stand-in, which
// says nothing about the new one.
func TestTerraformReplacesPlaceholder(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, tmpl := range []string{
		`          ~ API_KEY     = "changeme" -> "<<{an:31}7>>"`,
		`          ~ AUTH_TOKEN  = "placeholder" -> "<<{an:31}7>>"`,
		`          ~ JWT_SECRET  = "" -> "<<{an:31}7>>"`,
		`          ~ api_token   = null -> "<<{an:31}7>>"`,
		`          ~ API_KEY     = "/run/secrets/key" -> "<<{an:31}7>>"`,
		`          ~ DB_PASSWORD = "" -> "<<{an:15}7>>"`,
		`          ~ DB_PASSWORD = "test" -> "<<{an:15}7>>" # forces replacement`,
		`          ~ DB_PASSWORD = "<password>" -> "<<{an:15}7>>"`,
		`          ~ DB_PASSWORD = "" -> "<<kingfisher>>"`,
		"      \x1b[33m~\x1b[0m\x1b[0m DB_PASSWORD = \"\" \x1b[33m->\x1b[0m\x1b[0m \"<<{an:15}7>>\"",
		`{"line":"  ~ API_KEY = \"changeme\" -> \"<<{an:31}7>>\""}`,
	} {
		line, start, end := patterns.Expand(tmpl, rng)
		want := line[:start] + "[REDACTED:named_secret]" + line[end:] + "\n"
		if got := redact(t, e, line+"\n"); got != want {
			t.Errorf("\n got %q\nwant %q", got, want)
		}
		for i := range line {
			out := redactIdle(t, e, line[:i], line[i:]+"\n")
			if l := leaks(out, line[start:end], 5); l != "" {
				t.Fatalf("pause at %d of %q shows %q:\n%s", i, line, l, out)
			}
		}
	}
	for _, line := range []string{
		`  ~ password = "" -> (known after apply)`,
		`  ~ password = "" -> (sensitive value)`,
		`  ~ password = "test" -> null`,
		`  ~ token    = "" -> "changeme"`,
		`  ~ token    = "a" -> "my-app-tls-2024"`,
		`  ~ API_KEY  = "" -> "${var.api_key}"`,
		`  ~ secret_name = "" -> "aB3dE5fG7hJ9kL2mN4"`,
		`fn check(token: &str) -> Result2<Claims>`,
		`token: Token -> parse2(Token)`,
	} {
		if got := redact(t, e, line+"\n"); got != line+"\n" {
			t.Errorf("%q became %q", line, got)
		}
	}
}

// An old value that is no secret as a whole can still contain one.
func TestTerraformOldValueIsSearched(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, old := range []string{
		"host=db password=<<{an:15}7>>",
		"user=app password=<<{an:15}7>> host=db",
		"https://x.test/cb?token=<<{an:31}7>>",
	} {
		before, start, end := patterns.Expand(`  ~ API_TOKEN = "`+old+`" -> "`, rng)
		after, from, to := patterns.Expand(`<<{an:31}7>>"`, rng)
		out := redact(t, e, before+after+"\n")
		for _, secret := range []string{before[start:end], after[from:to]} {
			if l := leaks(out, secret, 5); l != "" {
				t.Errorf("%q shows %q", out, l)
			}
		}
	}
}
