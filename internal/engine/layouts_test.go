package engine

import (
	"bytes"
	"strings"
	"testing"
)

func TestSecretsBelowTheirName(t *testing.T) {
	e := New(defaults())
	const hidden = "[REDACTED:named_secret]"
	for in, want := range map[string]string{
		"machine h.example.com\n  login jo\n  password kingfisher\n":                                   "machine h.example.com\n  login jo\n  password " + hidden + "\n",
		"machine h login jo\npassword kingfisher\n":                                                    "machine h login jo\npassword " + hidden + "\n",
		"machine h\npassword kingfisher\nlogin jo\n":                                                   "machine h\npassword " + hidden + "\nlogin jo\n",
		"default\n password \"king fisher9\" # c\n":                                                    "default\n password \"" + hidden + "\" # c\n",
		"password kingfisher\n":                                                                        "password kingfisher\n",
		"  \"db\": {\n    \"sensitive\": true,\n    \"type\": \"string\",\n    \"value\": \"plain\"\n": "  \"db\": {\n    \"sensitive\": true,\n    \"type\": \"string\",\n    \"value\": \"" + hidden + "\"\n",
		"    \"sensitive\": true,\n    \"type\": \"number\",\n    \"value\": 5432\n":                   "    \"sensitive\": true,\n    \"type\": \"number\",\n    \"value\": \"" + hidden + "\"\n",
		"    \"sensitive\": false,\n    \"type\": \"string\",\n    \"value\": \"plain\"\n":             "    \"sensitive\": false,\n    \"type\": \"string\",\n    \"value\": \"plain\"\n",
		"    \"sensitive\": true,\n    \"type\": [\n      \"object\",\n    \"value\": {\n":             "    \"sensitive\": true,\n    \"type\": [\n      \"object\",\n    \"value\": {\n",
		"    \"sensitive\": true,\n    \"value\": {\n":                                                 "    \"sensitive\": true,\n    \"value\": {\n",
	} {
		if got := redact(t, e, in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		for i := range in {
			if got := redactIdle(t, e, in[:i], in[i:]); got != want {
				t.Errorf("pause at %d of %q\n got %q\nwant %q", i, in, got, want)
			}
		}
	}
}

// Letters alone, so that nothing but the rule itself holds the value back.
func TestPausesNeverRevealASpacedWord(t *testing.T) {
	e := New(defaults())
	const secret = "kingfisherxYz"
	for _, before := range []string{
		"requirepass ", "redis-server --requirepass ", "db:5432:app:jo:", "mysql -uroot -p", "sshpass -p ", "ssh-keygen -N '", "password\t", "A temporary password is generated for root@localhost: ",
	} {
		in := before + secret + "\n"
		if l := leaks(redact(t, e, in), secret, 4); l != "" {
			t.Errorf("%q shows %q", in, l)
		}
		for i := range in {
			if l := leaks(redactIdle(t, e, in[:i], in[i:]), secret, 4); l != "" {
				t.Fatalf("pause at %d of %q shows %q", i, in, l)
			}
		}
	}
}

func TestOtherPromptsAppear(t *testing.T) {
	e := New(defaults())
	for _, prompt := range []string{
		"The password is wrong. Try again? ", "mysql> ", "Is mysql -p right? [y/N] ", "パスワードを入力してください: ", "Enter host.name. Continue? ",
		"login jo\nPassword: ", "machine h\nContinue? ", "password\tof jo: ",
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

func TestCraftedLayoutsAreNotSlow(t *testing.T) {
	for _, unit := range []string{
		"MTIzNDU2Nzg5MDEyMzQ1Njc4.aaaaaa.", "パスワード：a1 ", "mysql -p", "mysql -e \"", "sshpass -p", "ssh-keygen -N ' ", "ssh-keygen -N a -P b ",
		"password\t", "requirepass a ", "password is generated for a", `"d":"a`, `"sensitive":true,"value":1,`,
	} {
		in := strings.Repeat(unit, 1<<17/len(unit))
		if d, slow := isSlow(t, in); slow {
			t.Errorf("%.40q... takes %v", in, d)
		}
	}
}
