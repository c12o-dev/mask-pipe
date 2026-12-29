package engine

import "testing"

// The names that make a plain word a secret, and those that do not.
func TestWordsAsPasswords(t *testing.T) {
	e := New(defaults())
	for in, want := range map[string]string{
		"password: abcdefghij\n":        "password: [REDACTED:named_secret]\n",
		"db.password=changeme\n":        "db.password=[REDACTED:named_secret]\n",
		"PWD=changeme\n":                "PWD=changeme\n", // the shell's directory
		"passphrase: changeme\n":        "passphrase: changeme\n",
		"client_secret: changeme\n":     "client_secret: changeme\n",
		"password: Incorrect!\n":        "password: Incorrect!\n",
		"password: letmein again\n":     "password: letmein again\n",
		"password: letmein, x: 1\n":     "password: [REDACTED:named_secret], x: 1\n",
		`{"password":"letmein"}` + "\n": `{"password":"[REDACTED:named_secret]"}` + "\n",
	} {
		if got := redact(t, e, in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestPausesNeverRevealAWord(t *testing.T) {
	e := New(defaults())
	for _, in := range []string{"password: kingfisher\n", `{"password": "kingfisher"}` + "\n", "x --password kingfisher\n", "Pwd=kingfisher;\n"} {
		for i := range in {
			if l := leaks(redactIdle(t, e, in[:i], in[i:]), "kingfisher", 3); l != "" {
				t.Errorf("pause at %d of %q shows %q", i, in, l)
			}
		}
	}
}

// The value has letters alone until its last character, so only the label in
// the list holds it back.
func TestPausesNeverRevealAValueInAList(t *testing.T) {
	e := New(defaults())
	const secret = "kingfisherxyzab7"
	in := `["--api-token","` + secret + `"]` + "\n"
	for i := range in {
		if l := leaks(redactIdle(t, e, in[:i], in[i:]), secret, 4); l != "" {
			t.Fatalf("pause at %d shows %q", i, l)
		}
	}
}
