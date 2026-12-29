package engine

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

const label = "[REDACTED:pem_private_key]"

func b64(rng *rand.Rand, n int) string {
	s, _, _ := patterns.Expand(fmt.Sprintf("{b64:%d}", n), rng)
	return s
}

// keyFormats are ways a private key reaches a terminal. %s is one body line.
var keyFormats = []struct {
	name             string
	begin, line, end string
	join             string
}{
	{"plain", "-----BEGIN RSA PRIVATE KEY-----", "%s", "-----END RSA PRIVATE KEY-----", "\n"},
	{"crlf", "-----BEGIN PRIVATE KEY-----", "%s", "-----END PRIVATE KEY-----", "\r\n"},
	{"openssh", "-----BEGIN OPENSSH PRIVATE KEY-----", "%s", "-----END OPENSSH PRIVATE KEY-----", "\n"},
	{"pgp", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n", "%s", "-----END PGP PRIVATE KEY BLOCK-----", "\n"},
	{"encrypted", "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n", "%s", "-----END EC PRIVATE KEY-----", "\n"},
	{"json or .env, one line", `  "private_key": "-----BEGIN PRIVATE KEY-----`, "%s", `-----END PRIVATE KEY-----\n",`, `\n`},
	{"doubly escaped", `{\"k\":\"-----BEGIN PRIVATE KEY-----`, "%s", `-----END PRIVATE KEY-----\\n\"}`, `\\n`},
	{"no breaks", "K=-----BEGIN PRIVATE KEY-----", "%s", "-----END PRIVATE KEY-----", ""},
	{"spaces for breaks", "K='-----BEGIN PRIVATE KEY-----", "%s", "-----END PRIVATE KEY-----'", " "},
	{"yaml", "  key: |\n    -----BEGIN PRIVATE KEY-----", "    %s", "    -----END PRIVATE KEY-----", "\n"},
	{"compose logs", "web-1  | -----BEGIN PRIVATE KEY-----", "web-1  | %s", "web-1  | -----END PRIVATE KEY-----", "\n"},
	{"coloured compose logs", "\x1b[36mweb-1  |\x1b[0m -----BEGIN PRIVATE KEY-----", "\x1b[36mweb-1  |\x1b[0m %s", "\x1b[36mweb-1  |\x1b[0m -----END PRIVATE KEY-----", "\n"},
	{"cat -n", "     1\t-----BEGIN PRIVATE KEY-----", "     2\t%s", "    28\t-----END PRIVATE KEY-----", "\n"},
	{"timestamps", "2026-12-26T10:00:00Z -----BEGIN PRIVATE KEY-----", "2026-12-26T10:00:00Z %s", "2026-12-26T10:00:00Z -----END PRIVATE KEY-----", "\n"},
	{"diff", "+-----BEGIN PRIVATE KEY-----", "+%s", "+-----END PRIVATE KEY-----", "\n"},
	{"source code", `  "-----BEGIN PRIVATE KEY-----\n" +`, `  "%s\n" +`, `  "-----END PRIVATE KEY-----\n";`, "\n"},
	{"json array", `["-----BEGIN PRIVATE KEY-----",`, ` "%s",`, ` "-----END PRIVATE KEY-----"]`, "\n"},
	{"grep colour", "\x1b[35mk.pem\x1b[0m:\x1b[31m-----BEGIN PRIVATE KEY-----\x1b[0m", "\x1b[35mk.pem\x1b[0m:\x1b[31m%s\x1b[0m", "\x1b[35mk.pem\x1b[0m:-----END PRIVATE KEY-----", "\n"},
	{"docker json-file log", `{"log":"-----BEGIN PRIVATE KEY-----\n","stream":"stdout","time":"1"}`, `{"log":"%s\n","stream":"stdout","time":"2"}`, `{"log":"-----END PRIVATE KEY-----\n","stream":"stdout","time":"3"}`, "\n"},
	{"logfmt", `level=info msg="-----BEGIN PRIVATE KEY-----" pod=a`, `level=info msg="%s" pod=a`, `level=info msg="-----END PRIVATE KEY-----" pod=a`, "\n"},
	{"table", "| -----BEGIN PRIVATE KEY----- |", "| %s |", "| -----END PRIVATE KEY----- |", "\n"},
	{"cat -A", "-----BEGIN PRIVATE KEY-----$", "%s$", "-----END PRIVATE KEY-----$", "\n"},
	{"list on one line", `['-----BEGIN PRIVATE KEY-----`, "%s", `-----END PRIVATE KEY-----']`, "', '"},
	{"function call", `x("-----BEGIN PRIVATE KEY-----\n"`, `  "%s\n"`, `  "-----END PRIVATE KEY-----\n")`, "\n"},
	{"percent-encoded", `k=-----BEGIN%20PRIVATE%20KEY-----`, `%s`, `-----END%20PRIVATE%20KEY-----`, `%0A`},
	{"ssh2", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", "%s", "---- END SSH2 ENCRYPTED PRIVATE KEY ----", "\n"},
	{"putty", "Private-Lines: 5", "%s", "Private-MAC: 00", "\n"},
}

// A key cut at any byte, with or without a pause there, must not show any of
// its body.
func TestPrivateKeyCutAnywhere(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, f := range keyFormats {
		t.Run(f.name, func(t *testing.T) {
			body := []string{b64(rng, 64), b64(rng, 64), b64(rng, 64), b64(rng, 64), b64(rng, 22) + "=="}
			parts := []string{f.begin}
			for _, l := range body {
				parts = append(parts, fmt.Sprintf(f.line, l))
			}
			doc := strings.Join(append(parts, f.end), f.join) + "\nafter\n"
			for i := 0; i <= len(doc); i++ {
				for _, out := range []string{
					redact(t, e, doc[:i]),
					redactIdle(t, e, doc[:i], doc[i:]),
				} {
					for _, l := range body {
						if got := leaks(out, l, 5); got != "" {
							t.Fatalf("cut at %d shows %q:\n%s", i, got, out)
						}
					}
				}
			}
			if out := redact(t, e, doc); !strings.HasSuffix(out, "after\n") || !strings.Contains(out, label) {
				t.Errorf("unexpected output:\n%s", out)
			}
		})
	}
}

// TestPrivateKeyAllSequences runs the engine on every sequence of up to
// maxLines line kinds and checks each result against docs/specs/005-engine.md:
//
//   - key material that follows a marker is never shown,
//   - every other line is shown, complete and in order,
//   - a line can vanish only if it is key material; otherwise what is hidden
//     leaves a label.
//
// Within that bound the check is complete.
func TestPrivateKeyAllSequences(t *testing.T) {
	maxLines := 5
	if testing.Short() {
		maxLines = 4
	}
	rng := newRand()
	token := "ghp_" + strings.Repeat("aB3", 12)
	const (
		begin = "-----BEGIN PRIVATE KEY-----"
		end   = "-----END PRIVATE KEY-----"
	)
	type kind struct {
		name, text  string
		shown       string // output while no key is open
		begin, end  bool
		long, short bool // key material
		hidden      string
		word        bool // an ordinary word that could also end a key
	}
	body, long, short := b64(rng, 64), b64(rng, 64), b64(rng, 9)+"="
	kinds := []kind{
		{name: "begin", text: begin, shown: label, begin: true},
		{name: "prefixed begin", text: "db | " + begin, shown: "db | " + label, begin: true},
		{name: "begin with body", text: "k=" + begin + `\n` + body, shown: "k=" + label, begin: true},
		{name: "mention", text: "no " + begin + " found!", shown: "no " + label + " found!", begin: true},
		{name: "end", text: end, shown: end, end: true, hidden: label},
		{name: "whole key", text: "k=" + begin + body + end + ";", shown: "k=" + label + ";", end: true},
		{name: "other block", text: "-----BEGIN CERTIFICATE-----", shown: "-----BEGIN CERTIFICATE-----", end: true},
		{name: "body", text: body, shown: body, long: true, hidden: label},
		{name: "prefixed body", text: "db | " + long, shown: "db | " + long, long: true, hidden: "db | " + label},
		{name: "JSON log", text: `{"log":"` + long + `\n","n":1}`, shown: `{"log":"` + long + `\n","n":1}`, long: true, hidden: `{"log":"` + label + `\n","n":1}`},
		{name: "short body", text: short, shown: short, short: true, hidden: label},
		{name: "log line", text: "10:32 GET /health 200 (3 ms)", shown: "10:32 GET /health 200 (3 ms)"},
		{name: "token", text: "t: " + token + " (new)", shown: "t: [REDACTED:github_token] (new)"},
		{name: "blank"},
		{name: "word", text: "Success", shown: "Success", word: true, hidden: label},
	}

	// accepts tries to explain out as the output of seq.
	var accepts func(seq []int, out []string, open, finished bool) bool
	accepts = func(seq []int, out []string, open, finished bool) bool {
		if len(seq) == 0 {
			return len(out) == 1 && out[0] == ""
		}
		k := kinds[seq[0]]
		var allowed []string
		vanish := false
		switch {
		case open && k.word:
			allowed = []string{k.hidden, k.shown}
		case open && (k.long || k.short || k.name == "end"):
			allowed, vanish = []string{k.hidden}, k.name != "JSON log"
			if k.short && finished { // the key had its last line already
				allowed = append(allowed, k.shown)
			}
		default:
			allowed = []string{k.shown}
		}
		switch {
		case k.begin:
			open, finished = true, false
		case k.end:
			open = false
		case k.long:
			finished = false
		case k.short:
			finished = true
		case k.word && open: // it may pass for the last line of the key
			finished = true
		}
		if vanish && accepts(seq[1:], out, open, finished) {
			return true
		}
		return len(out) > 1 && slices.Contains(allowed, out[0]) && accepts(seq[1:], out[1:], open, finished)
	}

	e := New(defaults())
	var checked atomic.Int64
	var walk func(t *testing.T, seq []int)
	walk = func(t *testing.T, seq []int) {
		var in strings.Builder
		for _, i := range seq {
			in.WriteString(kinds[i].text + "\n")
		}
		checked.Add(1)
		if out := redact(t, e, in.String()); !accepts(seq, strings.Split(out, "\n"), false, false) {
			var names []string
			for _, i := range seq {
				names = append(names, kinds[i].name)
			}
			t.Fatalf("%s\ngives\n%s", strings.Join(names, " -> "), out)
		}
		if len(seq) == maxLines {
			return
		}
		for i := range kinds {
			walk(t, append(seq, i))
		}
	}
	t.Cleanup(func() { t.Logf("%d sequences", checked.Load()) })
	for i := range kinds {
		t.Run(kinds[i].name, func(t *testing.T) {
			t.Parallel()
			walk(t, append(make([]int, 0, maxLines), i))
		})
	}
}

// Keys from one container interleaved with another container's log.
func TestPrivateKeyInterleavedWithLogs(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	var in strings.Builder
	in.WriteString("db | -----BEGIN PRIVATE KEY-----\n")
	var body []string
	for range 26 {
		l := b64(rng, 64)
		body = append(body, l)
		in.WriteString("web | GET /a/b/c 200\n")
		in.WriteString("db | " + l + "\n")
	}
	out := redact(t, e, in.String())
	for _, l := range body {
		if got := leaks(out, l, 5); got != "" {
			t.Fatalf("shows %q:\n%s", got, out)
		}
	}
	if n := strings.Count(out, "GET /a/b/c 200\n"); n != 26 {
		t.Errorf("%d of 26 log lines survived", n)
	}
}

func TestMentionOfMarkerDoesNotSwallowTheLog(t *testing.T) {
	e := New(defaults())
	in := "-----BEGIN PRIVATE KEY-----\n$ ls\nREADME\nsrc\nDONE\n"
	if got := redact(t, e, in); strings.Count(got, "\n") != 5 || !strings.HasSuffix(got, "src\nDONE\n") {
		t.Errorf("words after a mention: %q", got)
	}
	in = "-----BEGIN PRIVATE KEY-----\ncommit 53f411e7a1b2c3d4e5f60718293a4b5c6d7e8f90\nREADME\nsrc\n"
	if got := redact(t, e, in); strings.Count(got, "\n") != 4 {
		t.Errorf("a line vanished after a mention: %q", got)
	}
	in = "error: missing -----BEGIN PRIVATE KEY----- header in file\n"
	want := "error: missing " + label + " header in file\n"
	for i := range 20 {
		l := fmt.Sprintf("%d: served /static/js/app/main/index/%d in 3ms\n", i, i)
		in, want = in+l, want+l
	}
	// Soon after a mention this would pass for key material.
	digest := "sha256: 4c1a7a8d1a4b6e2f0c3d5e7f9a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f3a5b\n"
	in, want = in+digest, want+digest
	if got := redact(t, e, in); got != want {
		t.Errorf("log changed after a mention:\n%.500s", got)
	}
}

func TestPrivateKeyLineBreaks(t *testing.T) {
	e := New(defaults())
	for _, brk := range []string{"\n", "\r\n", "\r"} {
		in := strings.Join([]string{"a", "-----BEGIN PRIVATE KEY-----", b64(newRand(), 64), "Qw==", "-----END PRIVATE KEY-----", "", "b", ""}, brk)
		want := strings.Join([]string{"a", label, "", "b", ""}, brk)
		if got := redact(t, e, in); got != want {
			t.Errorf("%q:\n got %q\nwant %q", brk, got, want)
		}
	}
}

func TestPrivateKeyRuleCanBeDisabled(t *testing.T) {
	in := "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"
	if got := redact(t, New(Options{}), in); got != in {
		t.Errorf("got %q", got)
	}
}

// Encoding tools wrap their output, so the key goes on after the first line.
func TestWrappedEncodingOfPrivateKey(t *testing.T) {
	rng := newRand()
	for _, width := range []int{64, 76} {
		pem := "-----BEGIN RSA PRIVATE KEY-----\n" + b64(rng, 1500) + "\n-----END RSA PRIVATE KEY-----\n"
		var lines []string
		for enc := base64.StdEncoding.EncodeToString([]byte(pem)); enc != ""; {
			n := min(width, len(enc))
			lines, enc = append(lines, enc[:n]), enc[n:]
		}
		got := redact(t, New(defaults()), "before\n"+strings.Join(lines, "\n")+"\nafter this\n")
		if want := "before\n[REDACTED:encoded_private_key]\nafter this\n"; got != want {
			t.Errorf("width %d: got\n%s", width, got)
		}
	}
}

// Line numbers grow from "9:" to "10:", and timestamps drop trailing zeros.
func TestPrivateKeyBehindPrefixOfChangingWidth(t *testing.T) {
	rng := newRand()
	for _, last := range []int{4, 24, 60} {
		for _, prefix := range []func(i int) string{
			func(i int) string { return fmt.Sprintf("%d:", i) },
			func(i int) string { return "2026-12-26T10:00:00." + strings.Repeat("7", 1+i*5%9) + "Z " },
		} {
			body := b64(rng, 9*64+last)
			var in strings.Builder
			for i := range 11 {
				l := "-----BEGIN PRIVATE KEY-----"
				if i > 0 {
					l = body[(i-1)*64 : min(i*64, len(body))]
				}
				in.WriteString(prefix(i) + l + "\n")
			}
			out := redact(t, New(defaults()), in.String())
			if l := leaks(out, body, 4); l != "" && (last > 4 || strings.HasPrefix(prefix(1), "1:")) {
				t.Errorf("last line of %d: shows %q in\n%s", last, l, out)
			}
		}
	}
}

// A digest on a line of its own could be a key line, but not this long after a
// marker that nothing followed.
func TestMentionOfMarkerIsForgotten(t *testing.T) {
	log := "missing -----BEGIN PRIVATE KEY-----\n" + strings.Repeat("still working on it ...\n", 10) + "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n"
	got := redact(t, New(defaults()), log)
	if want := strings.Replace(log, "-----BEGIN PRIVATE KEY-----", "[REDACTED:pem_private_key]", 1); got != want {
		t.Errorf("got\n%s", got)
	}
}

// Lines may only vanish without a label when they certainly belong to a key.
func TestPathAfterMentionDoesNotVanish(t *testing.T) {
	got := redact(t, New(defaults()), "missing -----BEGIN PRIVATE KEY-----\nusr/local/share/verylongdirectoryname/another\nnext step\n")
	if want := strings.Repeat("[REDACTED:pem_private_key]\n", 2) + "next step\n"; got != "missing "+want {
		t.Errorf("got\n%s", got)
	}
}

func TestHashesAfterMentionOfMarkerStayVisible(t *testing.T) {
	const log = "\n53f411e7a1b2c3d4e5f60718293a4b5c6d7e8f90\ncommit 0fda1f6aa1b2c3d4e5f60718293a4b5c6d7e8f91\nall done\n"
	got := redact(t, New(defaults()), "error: expected -----BEGIN PRIVATE KEY----- in tls.key"+log)
	if want := "error: expected [REDACTED:pem_private_key] in tls.key" + log; got != want {
		t.Errorf("got\n%s", got)
	}
}

// The key was cut after its first line, which stood on the marker's line, and
// another program's output came before the rest.
func TestPrivateKeyBegunOnTheMarkerLineStaysHidden(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	first, rest := b64(rng, 64), b64(rng, 64)
	for _, gap := range []int{7, 8, 50, 199} {
		in := `k=-----BEGIN PRIVATE KEY-----\n` + first + "\n" + strings.Repeat("GET /health 200\n", gap) + rest + "\n"
		if got := leaks(redact(t, e, in), rest, 5); got != "" {
			t.Errorf("shows %q after %d other lines", got, gap)
		}
	}
	for _, word := range []string{"header", "/etc/nginx/ssl/private/server.key", `", "configuration"`, "internationalization"} {
		in := "missing -----BEGIN PRIVATE KEY----- " + word + "\n" + strings.Repeat("GET /health 200\n", 8) + rest + "\n"
		if got := redact(t, e, in); !strings.HasSuffix(got, rest+"\n") {
			t.Errorf("%q after a mention passed for a key:\n%s", word, got)
		}
	}
}

// After a key that was cut short, the first line of other output can look like
// the last line of the key. It may be hidden, but not without a trace.
func TestLineAfterCutKeyDoesNotVanish(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	for _, prefix := range []string{"", "    ", "db | "} {
		key := prefix + "-----BEGIN PRIVATE KEY-----\n" + prefix + b64(rng, 64) + "\n" + prefix + b64(rng, 64) + "\n"
		for _, line := range []string{
			"Success", "README", "done", "OK", "Python3", "src/main", "4096", "PASSWORD=",
			"usr/local/share/verylongdirectoryname/another", strings.Repeat("=", 64), strings.Repeat("/", 20),
		} {
			before := strings.Count(redact(t, e, key), "\n")
			got := redact(t, e, key+prefix+line+"\n10:32 GET / 200 (3 ms)\n")
			if strings.Count(got, "\n") != before+2 || !strings.HasSuffix(got, "\n10:32 GET / 200 (3 ms)\n") {
				t.Errorf("%q after a cut key with prefix %q leaves no trace:\n%s", line, prefix, got)
			}
		}
	}
	// Encoded keys remember the column of their first line.
	pem := base64.StdEncoding.EncodeToString([]byte("-----BEGIN RSA PRIVATE KEY-----\n" + b64(rng, 800)))
	got := redact(t, e, "db | "+pem[:76]+"\ndb | "+pem[76:152]+"\ndb | Success\n")
	if !strings.HasSuffix(got, "\n"+label+"\n") {
		t.Errorf("word after an encoded key:\n%s", got)
	}
}

// Nothing vanishes before a line has looked like a key, not even padding.
func TestPaddingAfterMentionDoesNotVanish(t *testing.T) {
	got := redact(t, New(defaults()), "missing -----BEGIN PRIVATE KEY-----\nusr/local/share/verylongdirectoryname/another\nYWJjZA==\n")
	if want := "missing " + strings.Repeat(label+"\n", 3); got != want {
		t.Errorf("got\n%s", got)
	}
}

// Only the headers between the marker and the key belong to it.
func TestHeadersAfterCutKeyAreShown(t *testing.T) {
	const log = "HTTP/1.1 200 OK\nx-request-id: abc\nVersion: 1.2.3\nComment: hi\n"
	got := redact(t, New(defaults()), "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"+b64(newRand(), 64)+"\n"+log)
	if want := label + "\n" + log; got != want {
		t.Errorf("got\n%s", got)
	}
}

// A blank inside a key line must not make the piece in front of it visible.
func TestPrivateKeyLineWithBlankInside(t *testing.T) {
	rng := newRand()
	key := "-----BEGIN PRIVATE KEY-----\n" + b64(rng, 64) + "\n" + b64(rng, 64) + "\n"
	const piece = "ABCDEabcde1"
	for _, rest := range []string{"ABCDabcdABCDabcdABCD", b64(rng, 40)} {
		line := piece + " " + rest + "\n"
		if got := leaks(redact(t, New(defaults()), key+line), piece, 5); got != "" {
			t.Errorf("shows %q in front of %q", got, rest)
		}
	}
}

// A base64 encoding on a single line is complete: what follows is ordinary.
func TestLinesAfterEncodedKeyOnOneLineAreShown(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("-----BEGIN PRIVATE KEY-----\n" + b64(newRand(), 300)))
	after := "aB3dE5fG7hJ9aB3dE5fG7hJ9\n"
	if got := redact(t, New(defaults()), encoded+"\n"+after); !strings.HasSuffix(got, "]\n"+after) || leaks(got, encoded, 8) != "" {
		t.Errorf("got %q", got)
	}
}

func TestSettingsAfterACutKeyAreShown(t *testing.T) {
	rng := newRand()
	e := New(defaults())
	key := "-----BEGIN RSA PRIVATE KEY-----\n" + b64(rng, 64) + "\n"
	for _, line := range []string{"status=ok", "user=jo", "exitcode=0", "a=b=c", "message=somethinghappenedtoday"} {
		for _, between := range []string{"", "2026-12-20 INFO next line\n"} {
			if got := redact(t, e, key+between+line+"\n"); got != label+"\n"+between+line+"\n" {
				t.Errorf("%q after a key that was cut: %q", line, got)
			}
		}
	}
	for _, line := range []string{"k=" + b64(rng, 20) + "aB3", "aB3dE=3D", "aB3dEf7=", b64(rng, 32)} {
		if got := redact(t, e, key+line+"\n"); strings.Contains(got, line) {
			t.Errorf("%q may belong to the key: %q", line, got)
		}
	}
}
