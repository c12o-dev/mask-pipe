package engine

import (
	"bytes"
	"testing"
)

// The labels of sql_password are ordinary words, so they must not hold back a
// prompt that waits for an answer.
func TestPromptsAboutPasswordsAppear(t *testing.T) {
	e := New(defaults())
	for _, prompt := range []string{
		"Password for 'https://bob@git.example.com': ",
		"[sudo] password for 'bob': ",
		"Set password for 'bob' [y/N] ",
		`Type password "again" now? `,
		"Users are identified by name. Continue? [y/N] ",
		`Set password to "default"? [y/N] `,
		"Login password 'admin' is weak. Change it? [y/N] ",
		`Run "ALTER USER app WITH PASSWORD '***'"? [y/N] `,
		"Create user jo with password? [y/N] ",
	} {
		var out bytes.Buffer
		s := e.NewStream(&out)
		s.Write([]byte(prompt))
		if err := s.Idle(); err != nil {
			t.Fatal(err)
		}
		if got := out.String(); got != prompt {
			t.Errorf("shows %q of %q while waiting", got, prompt)
		}
	}
}

// An unquoted password can begin like a word that stands for no password.
func TestPauseInUnquotedSQLPassword(t *testing.T) {
	e := New(defaults())
	for _, begin := range []string{"random", "null", "xx"} {
		in := "CREATE USER app IDENTIFIED BY " + begin
		if got := redactIdle(t, e, in, "7Battery9x;\n"); got != "CREATE USER app IDENTIFIED BY [REDACTED:sql_password];\n" {
			t.Errorf("shows %q", got)
		}
	}
}
