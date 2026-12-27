package engine

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/c12o-dev/mask-pipe/patterns"
)

func TestStream(t *testing.T) {
	gh := "ghp_" + strings.Repeat("aB3", 12)
	tests := []struct{ name, in, want string }{
		{"plain text", "hello\nworld", "hello\nworld"},
		{"empty lines and CRLF", "\n\r\n\r\ra\r\n", "\n\r\n\r\ra\r\n"},
		{"token", "a " + gh + " b\n", "a [REDACTED:github_token] b\n"},
		{"two on a line", gh + "," + gh, "[REDACTED:github_token],[REDACTED:github_token]"},
		{"coloured in the middle", "\x1b[33m" + gh[:9] + "\x1b[1m" + gh[9:] + "\x1b[0m.", "\x1b[33m[REDACTED:github_token]\x1b[1m\x1b[0m."},
		{"hyperlink target", "\x1b]8;;https://u:p4ssw0rd9@h/\x1b\\text", "\x1b]8;;https://u:[REDACTED:db_url_password]@h/\x1b\\text"},
		{"most specific rule names an overlap", "GITHUB_TOKEN=" + gh, "GITHUB_TOKEN=[REDACTED:github_token]"},
		{"terraform change", `~ password = "aB3dE5fG7hJ9" -> "zY8xW6vU4tS2"`, `~ password = "[REDACTED:named_secret]" -> "[REDACTED:named_secret]"`},
		{"tput sgr0", "\x1b[1mDB_PASSWORD\x1b(B\x1b[m=aB3dE5fG7hJ9", "\x1b[1mDB_PASSWORD\x1b(B\x1b[m=[REDACTED:named_secret]"},
		{"colour written out in JSON", `{"log":"\u001b[32mDB_PASSWORD\u001b[0m=aB3dE5fG7hJ9"}`, `{"log":"\u001b[32mDB_PASSWORD\u001b[0m=[REDACTED:named_secret]"}`},
		{"Kubernetes env", "- name: DB_PASSWORD\n  value: aB3dE5fG7hJ9kL\n- name: LOG\n  value: aB3dE5fG7hJ9kL\n", "- name: DB_PASSWORD\n  value: [REDACTED:named_secret]\n- name: LOG\n  value: aB3dE5fG7hJ9kL\n"},
		{"ECS env, indented", "{\n \"name\": \"DB_PASSWORD\",\r\n \"value\": \"abc\"\r\n}", "{\n \"name\": \"DB_PASSWORD\",\r\n \"value\": \"[REDACTED:named_secret]\"\r\n}"},
		{"Kubernetes reference", "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n", "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n"},
		{"progress bar", "10%\r20%\r", "10%\r20%\r"},
		{"not UTF-8", "\xff\xfe " + gh + "\x00\n", "\xff\xfe [REDACTED:github_token]\x00\n"},
	}
	e := New(defaults())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := redact(t, e, tt.in); got != tt.want {
				t.Errorf("\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestDisplay(t *testing.T) {
	gh := "ghp_" + strings.Repeat("aB3", 11) + "wxyz"
	two := 2
	custom := []Custom{
		{Name: "id", Regex: regexp.MustCompile(`emp-[0-9]{8}`), ShowTail: &two},
		{Name: "host", Regex: regexp.MustCompile(`\bcorp\.\w+$`), Replacement: "<host>"},
	}
	tests := []struct {
		name     string
		disp     Display
		in, want string
	}{
		{"label", Display{}, gh, "[REDACTED:github_token]"},
		{"label and tail", Display{ShowTail: 4}, gh, "[REDACTED:github_token ...wxyz]"},
		{"mask character hides the length", Display{MaskChar: "*"}, gh, "********"},
		{"mask character and tail", Display{MaskChar: "#", ShowTail: 4}, gh, "########wxyz"},
		{"short values never show a large share", Display{ShowTail: 8}, "DB_PASSWORD=hunter22", "DB_PASSWORD=[REDACTED:named_secret ...22]"},
		{"custom rule's own tail", Display{}, "emp-12345678", "[REDACTED:custom:id ...78]"},
		{"custom replacement and anchors", Display{}, "to corp.example", "to <host>"},
		{"dry run", Display{DryRun: true}, "a " + gh, "a [MATCH:github_token]" + gh + "[/MATCH]"},
		{"dry run in colour", Display{DryRun: true, Color: true}, "a " + gh, "a \x1b[31m" + gh + "\x1b[0m"},
		{"private keys never show a tail", Display{ShowTail: 4}, "-----BEGIN PRIVATE KEY-----" + gh[4:], label},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := defaults()
			o.Custom, o.Display = custom, tt.disp
			if got := redact(t, New(o), tt.in); got != tt.want {
				t.Errorf("\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestAllowlist(t *testing.T) {
	o := defaults()
	o.Allowlist = []*regexp.Regexp{regexp.MustCompile("^AKIAIOSFODNN7EXAMPLE$")}
	in := "AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLF\n"
	if got, want := redact(t, New(o), in), "AKIAIOSFODNN7EXAMPLE [REDACTED:aws_access_key]\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestKnownValues(t *testing.T) {
	const secret = `correct horse/"battery"`
	o := defaults()
	o.KnownValues = []string{secret, "first line here\nsecond line here\n"}
	e := New(o)
	for _, in := range []string{
		"it is " + secret + ".",
		`{"p":"correct horse/\"battery\""}`,
		"?p=correct+horse%2F%22battery%22&x",
		"/p/correct%20horse%2F%22battery%22/x",
		"b64 Y29ycmVjdCBob3JzZS8iYmF0dGVyeSI= x",
		"x second line here y",
		"\x1b[1mcorrect \x1b[0mhorse/\"battery\"",
	} {
		for i := range in {
			out := redactIdle(t, e, in[:i], in[i:])
			if !strings.Contains(out, "[REDACTED:known_value]") {
				t.Fatalf("%q, paused at %d: %q", in, i, out)
			}
			if l := leaks(out, in[strings.IndexAny(in, "cCY"):][:min(12, len(in)-strings.IndexAny(in, "cCY"))], 12); l != "" && strings.HasPrefix(in, "it is") {
				t.Fatalf("%q, paused at %d shows %q", in, i, l)
			}
		}
	}
}

func TestPromptAppearsWithoutNewline(t *testing.T) {
	e := New(defaults())
	for _, prompt := range []string{"Continue? [y/N] ", "Password: ", "Enter name:", "[sudo] password for bob: ", "Uploading 45%", "$ "} {
		var out bytes.Buffer
		s := e.NewStream(&out)
		s.Write([]byte(prompt))
		if out.Len() != 0 {
			t.Errorf("%q: shown before the pause", prompt)
		}
		s.Idle()
		if out.String() != prompt {
			t.Errorf("%q: shows %q after a pause", prompt, out.String())
		}
	}
}

func TestCustomRulesAndPrompts(t *testing.T) {
	o := defaults()
	o.Custom = []Custom{{Name: "x", Regex: regexp.MustCompile(`corp-[a-z0-9]{8}`), Replacement: "<corp>"}}
	if got := redactIdle(t, New(o), "api_key: corp-abcd", "ef12 Go? ", "y"); got != "api_key: <corp> Go? y" {
		t.Errorf("got %q", got)
	}
	var out bytes.Buffer
	s := New(o).NewStream(&out)
	s.Write([]byte("Continue? [y/N] "))
	if s.Idle(); out.String() != "Continue? [y/N] " {
		t.Errorf("prompt: %q", out.String())
	}
}

func TestOverlappingMatchesHideTheirUnion(t *testing.T) {
	o := Options{Custom: []Custom{{Name: "a", Regex: regexp.MustCompile(`abcd`)}, {Name: "b", Regex: regexp.MustCompile(`cdef`)}}}
	if got := redact(t, New(o), "-abcdef-"); got != "-[REDACTED:custom:a]-" {
		t.Errorf("got %q", got)
	}
}

func TestCustomRulesHoldUnfinishedLines(t *testing.T) {
	o := defaults()
	o.Custom = []Custom{{Name: "x", Regex: regexp.MustCompile(`a.*z`)}}
	if got := redactIdle(t, New(o), "a b", " c z\n"); got != "[REDACTED:custom:x]\n" {
		t.Errorf("got %q", got)
	}
}

// Input without line breaks must neither exhaust memory nor hide a secret that
// straddles a cut, wherever the secret falls.
func TestOverlongLines(t *testing.T) {
	gh := "ghp_" + strings.Repeat("aB3", 12)
	e := New(defaults())
	e.maxLine, e.overlap = 700, 120
	for offset := range 1500 {
		in := strings.Repeat("lorem, ", offset/7) + strings.Repeat(".", offset%7) + " " + gh + strings.Repeat(" ipsum", 200)
		out := redact(t, e, in)
		if want := strings.Replace(in, gh, "[REDACTED:github_token]", 1); out != want {
			t.Fatalf("offset %d:\n got %q\nwant %q", offset, out, want)
		}
	}
	huge := "DB_PASSWORD=" + strings.Repeat("Xy9", 3000)
	if out := redact(t, e, huge+" next\n"); out != "DB_PASSWORD=[REDACTED:named_secret] next\n" {
		t.Errorf("oversized value: %.200q", out)
	}
	var out bytes.Buffer
	s := New(defaults()).NewStream(&out)
	for range 64 {
		s.Write(bytes.Repeat([]byte("x"), 1<<18))
	}
	if cap(s.buf) > 4*defaultMaxLine {
		t.Errorf("buffer grew to %d bytes", cap(s.buf))
	}
}

// Lines that a small slip in the code would crash on, or redact too much of.
func TestExactOutputAtTheEdges(t *testing.T) {
	gh := "ghp_" + strings.Repeat("aB3", 12)
	tests := []struct{ name, in, want string }{
		{"colon first", ": wrong password\n", ": wrong password\n"},
		{"equals sign first", "= wrong password\n", "= wrong password\n"},
		// A limit, not a goal: formats are looked for only where a word begins.
		{"a word that ends in m is no colour code", "item" + gh + "\n", "item" + gh + "\n"},
		{"the closing quote is no part of a value", `run "api_key: aB3dE5fG7hJ9"x` + "\n", `run "api_key: [REDACTED:named_secret]"x` + "\n"},
	}
	e := New(defaults())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := redact(t, e, tt.in); got != tt.want {
				t.Errorf("\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

// The label or marker is the first thing on the line, with nothing before it.
func TestPausesNeverRevealASecretAtTheLineStart(t *testing.T) {
	e := New(defaults())
	// No digit at first: a word with digits is held back for another reason.
	body := "abcDEFghiJKLmnoPQR" + strings.Repeat("aB3dE5fG7hJ9", 4)
	for _, in := range []string{"Bearer " + body, "-----BEGIN PRIVATE KEY-----" + body} {
		for i := range in {
			if l := leaks(redactIdle(t, e, in[:i], in[i:]+"\n"), body, 5); l != "" {
				t.Fatalf("pause at %d of %q shows %q", i, in, l)
			}
		}
	}
}

func TestOversizedValueEndsBetweenReads(t *testing.T) {
	e := New(defaults())
	e.maxLine, e.overlap = 700, 120
	if got := redact(t, e, "DB_PASSWORD="+strings.Repeat("Xy9", 1000), " next\n"); got != "DB_PASSWORD=[REDACTED:named_secret] next\n" {
		t.Errorf("got %q", got)
	}
}

// Progress bars often send the carriage return first, in a read of its own.
func TestCarriageReturnFirstInAReadEndsTheLine(t *testing.T) {
	var out bytes.Buffer
	s := New(defaults()).NewStream(&out)
	s.Write([]byte("10%"))
	s.Write([]byte("\r20%"))
	if out.String() != "10%\r" {
		t.Errorf("got %q", out.String())
	}
}

func TestPump(t *testing.T) {
	gh := "ghp_" + strings.Repeat("aB3", 12)
	in := strings.Repeat("line with "+gh+" inside\n", 5000)
	want := strings.ReplaceAll(in, gh, "[REDACTED:github_token]")
	var out bytes.Buffer
	s, err := New(defaults()).Pump(&out, iotest.HalfReader(strings.NewReader(in)))
	if err != nil || out.String() != want {
		t.Fatalf("err %v, output differs: %t", err, out.String() != want)
	}
	if s.Redactions() != 5000 {
		t.Errorf("Redactions() = %d", s.Redactions())
	}

	boom := errors.New("boom")
	out.Reset()
	if _, err := New(defaults()).Pump(&out, io.MultiReader(strings.NewReader("tail"), iotest.ErrReader(boom))); err != boom || out.String() != "tail" {
		t.Errorf("read error: got %v and %q", err, out.String())
	}
	if _, err := New(defaults()).Pump(brokenWriter{}, strings.NewReader("a\n")); err == nil {
		t.Error("write error was ignored")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPumpShowsPromptWhileInputIsOpen(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	shown := make(chan string, 1)
	go New(defaults()).Pump(writerFunc(func(p []byte) { shown <- string(p) }), r)
	w.Write([]byte("Continue? "))
	select {
	case got := <-shown:
		if got != "Continue? " {
			t.Errorf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("prompt was not shown")
	}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

// A crafted line must not freeze the viewer. The limit is generous; quadratic
// behaviour takes minutes on this much input.
func TestCraftedLinesAreNotSlow(t *testing.T) {
	size, limit := 1<<19, 6*time.Second
	if testing.Short() {
		size, limit = 1<<15, 1500*time.Millisecond
	}
	for _, unit := range []string{
		"xghs_", "TOKEN=${", "TOKEN=abc ", "-----BEGIN PRIVATE KEY-----", "x://u:p/", "http://h:8080/a,", `password="a b `, "--password ", "password:", "a@b://",
		`{"key":"name","path":"/x","url":"http://h:80/a"},`, `{"name":"DB_PASSWORD",`, "eyJabcdefghijk.", "AKIA", "authorization: basic ", "curl -u ", "\x1b[", "cookie:a=", "|", "Bearer ", "\\u001b[", "<password>",
	} {
		in := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		redactIdle(t, New(defaults()), in[:size/3], in[size/3:size/2], in[size/2:])
		if d := time.Since(start); d > limit {
			t.Errorf("%q repeated to %d KB takes %v", unit, size>>10, d)
		} else {
			t.Logf("%-50q %v", unit, d.Round(time.Millisecond))
		}
	}
}

// --- Properties that must hold for any input ---

func split(data []byte, seed uint64) []string {
	rng := rand.New(rand.NewPCG(seed, 0))
	var parts []string
	for len(data) > 0 {
		n := 1 + rng.IntN(min(len(data), 1+rng.IntN(64)))
		parts = append(parts, string(data[:n]))
		data = data[n:]
	}
	return parts
}

func seedCorpus(f *testing.F) {
	rng := newRand()
	for i, r := range patterns.Builtins {
		for _, tmpl := range r.Examples[:2] {
			line, _, _ := patterns.Expand(tmpl, rng)
			f.Add([]byte("before\r\n"+line+"\nafter "+line), uint64(i))
		}
	}
	for i, k := range keyFormats {
		f.Add([]byte(k.begin+k.join+strings.ReplaceAll(k.line, "%s", b64(rng, 64))+k.join+k.end+"\nafter"), uint64(i))
	}
	f.Add([]byte("a\x1b[31mb\x1b]8;;x\x07\r\r\n\n\x1b"), uint64(1))
}

func smallEngine(o Options) *Engine {
	e := New(o)
	e.maxLine, e.overlap = 600, 200
	return e
}

func FuzzOutputDoesNotDependOnChunks(f *testing.F) {
	seedCorpus(f)
	e, small := New(defaults()), smallEngine(defaults())
	f.Fuzz(func(t *testing.T, data []byte, seed uint64) {
		for _, e := range []*Engine{e, small} {
			whole := redact(t, e, string(data))
			if got := redact(t, e, split(data, seed)...); got != whole {
				t.Fatalf("chunks\n got %q\nwant %q", got, whole)
			}
		}
	})
}

// A dry run only inserts markers, so removing them must give back the input.
// This shows that the engine never loses, repeats or reorders a byte outside
// what it redacts.
func FuzzEverythingElseIsPreserved(f *testing.F) {
	seedCorpus(f)
	o := defaults()
	o.Display.DryRun = true
	e, small := New(o), smallEngine(o)
	marks := regexp.MustCompile(`\[MATCH:[a-z0-9_]+\]|\[/MATCH\]`)
	f.Fuzz(func(t *testing.T, data []byte, seed uint64) {
		if marks.Match(data) {
			t.Skip()
		}
		for i, e := range []*Engine{e, small} {
			for _, out := range []string{redact(t, e, split(data, seed)...), redactIdle(t, e, split(data, seed)...)} {
				if got := marks.ReplaceAllString(out, ""); got != string(data) && !(i == 1 && len(data) >= e.maxLine) {
					t.Fatalf("got %q\nwant %q", got, data)
				}
			}
		}
	})
}

// A token stays hidden whatever surrounds it and wherever the input pauses.
func FuzzTokenIsNeverShown(f *testing.F) {
	rng := newRand()
	var tokens []string
	for _, r := range patterns.Builtins {
		if r.Context || r.MidWord {
			continue
		}
		line, start, end := patterns.Expand(r.Examples[0], rng)
		holdsKeyword := slices.ContainsFunc(r.Keywords, func(w string) bool { return strings.Contains(line[start:end], w) })
		if holdsKeyword { // otherwise it is a secret only within its URL
			tokens = append(tokens, line[start:end])
		}
	}
	f.Add([]byte("a "), []byte(" b\n"), uint64(3), uint(2))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\n"), []byte("\r\n"), uint64(3), uint(20))
	f.Add([]byte("\x1b[31m"), []byte("\x1b[0m"), uint64(4), uint(7))
	f.Add([]byte("https://a:"), []byte("@b"), uint64(5), uint(9))
	e := New(defaults())
	f.Fuzz(func(t *testing.T, before, after []byte, seed uint64, pick uint) {
		token := tokens[pick%uint(len(tokens))]
		if bytes.Contains(before, []byte("wilio")) || strings.Contains(string(before)+string(after), token[len(token)-8:]) {
			t.Skip()
		}
		in := string(before) + " " + token + " " + string(after)
		for _, out := range []string{redact(t, e, in), redactIdle(t, e, split([]byte(in), seed)...)} {
			if l := leaks(out, token[len(token)-16:], 8); l != "" {
				t.Fatalf("%q shows %q of %q in %q", in, l, token, out)
			}
		}
	})
}

func FuzzKeywordSetMatchesNaiveSearch(f *testing.F) {
	var words [][]string
	for _, r := range patterns.Builtins {
		words = append(words, r.Keywords)
	}
	set := newKeywordSet(words)
	f.Add([]byte("AKIA ghp_ghs_ api_keysecret_access_key://"))
	f.Fuzz(func(t *testing.T, line []byte) {
		found := make(bitset, set.words)
		set.scan(line, found)
		low := make([]byte, len(line))
		for i, c := range line {
			low[i] = lower(c)
		}
		for i, ws := range words {
			want := false
			for _, w := range ws {
				want = want || bytes.Contains(low, []byte(strings.ToLower(w)))
			}
			if found.has(i) != want {
				t.Fatalf("rule %d in %q: got %t, want %t", i, line, found.has(i), want)
			}
		}
	})
}

func benchmark(b *testing.B, block string) {
	data := []byte(strings.Repeat(block, 1<<20/len(block)+1))
	e := New(defaults())
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		s := e.NewStream(io.Discard)
		s.Write(data)
		s.Close()
	}
}

func BenchmarkLogLines(b *testing.B) {
	benchmark(b, "2026-12-26T10:32:14.123Z INFO  [http-nio-8080-exec-1] c.e.web.UserController - GET /api/users/42 200 34ms\n")
}

func BenchmarkLogLinesWithTokens(b *testing.B) {
	benchmark(b, "2026-12-26T10:32:14.123Z INFO auth ok token=ghp_"+strings.Repeat("aB3", 12)+" user=42\n")
}
