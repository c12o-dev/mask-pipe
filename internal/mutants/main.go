// Command mutants breaks the program on purpose, one change at a time, and
// checks that the tests notice. A guarantee whose tests cannot fail is not
// guarded. Run it from the repository root: go run ./internal/mutants
package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type mutant struct{ breaks, file, old, new string }

const (
	stream     = "internal/engine/stream.go"
	privateKey = "internal/engine/privatekey.go"
	detect     = "internal/engine/detect.go"
	context    = "patterns/context.go"
)

var mutants = []mutant{
	{"key: material is hidden until END", privateKey, "runs = append(runs, [2]int{start, m[1]})", ""},
	{"key: one ordinary line does not end a key", privateKey, "if k.other >= graceKey ||", "if k.other >= 1 ||"},
	{"key: a mention does not swallow the log", privateKey, "!k.began && k.other >= graceMention", "false"},
	{"key: a key is over only after 200 ordinary lines", privateKey, "graceKey     = 200", "graceKey     = 100"},
	{"key: a key begun on the marker's line is no mention", privateKey, "began: began, ", "began: began && false, "},
	{"key: a path after a mention is no key", privateKey, " && hasAllClasses(tail[:inline])", ""},
	{"key: long runs elsewhere do not keep a key open", privateKey, "if !found && (inPlace || k.width < longRun || k.last || start == k.prefix) {", "if !found {"},
	{"key: short last line", privateKey, "fits := k.width >= shortRun && !k.last && n <= k.width", "fits := false"},
	{"key: container and timestamp prefixes", privateKey, "inPlace := start == k.prefix && !k.last &&", "inPlace := false &&"},
	{"key: a log entry around each line", privateKey, "k.tail != \"\" && tailOf(plain[m[1]:]) == k.tail", "false"},
	{"key: material after the marker on the same line", privateKey, "end += inline\n", "\n"},
	{"key: another block ends a key", privateKey, "} else if otherBegin.Match(plain) {", "} else if false {"},
	{"key: digests are not key material", privateKey, "if isHash(plain[start:m[1]]) {", "if false {"},
	{"key: paths do not vanish", privateKey, "k.sure = k.sure || hasAllClasses(plain[start:end])", "k.sure = true"},
	{"key: words after a cut key do not vanish", privateKey, "if expected && k.sure && certain(plain[start:end]) {", "if expected && k.sure {"},
	{"key: lines with more than the key do not vanish", privateKey, "return [][2]int{{0, end}}, false", "return nil, true"},
	{"key: a piece in front of the key's end is hidden", privateKey, "return [][2]int{{0, end}}, false", "return [][2]int{{start, end}}, false"},
	{"key: headers after the body are ordinary lines", privateKey, "k.width == 0 && keyHeader", "keyHeader"},
	{"key: line numbers in front change width", privateKey, "\t\t\tk.prefix = start\n", ""},
	{"key: wrapped base64 of a key", privateKey, "k.beginEncoded(plain)", ""},
	{"stream: a pause holds back values in a list", stream, "return i + m[1]", "_ = m"},
	{"stream: a pause holds back labelled values", stream, "hold = min(hold, v)", ""},
	{"stream: a pause holds back values after a space", stream, "hold = min(hold, afterLabel(line, i+len(w), true))", ""},
	{"stream: a pause holds back tokens", stream, "if bytes.Contains(low[word:], w) {", "if false {"},
	{"stream: a pause holds back key markers", stream, "hold = min(hold, i)", ""},
	{"stream: a pause holds back a key marker that starts the line", stream, "if i := bytes.Index(line, []byte(w)); i >= 0 {", "if i := bytes.Index(line, []byte(w)); i > 0 {"},
	{"stream: a pause holds back known values", stream, "hold = min(hold, len(line)-n)", ""},
	{"stream: a pause holds back lines for custom rules with spaces", stream, "|| s.engine.detector.customSpaces", ""},
	{"stream: name and value on separate lines", stream, "s.namedAbove = patterns.NamesSecret(plain)", ""},
	{"stream: CRLF of a hidden line is hidden", stream, "case brk == '\\n' && s.afterCR:", "case false:"},
	{"stream: the end of a long line is kept", stream, "cut := len(s.buf) - s.engine.overlap", "cut := len(s.buf)"},
	{"stream: an oversized secret is skipped to its end", stream, "if s.sent == len(s.buf) {\n		s.reset()\n		s.skipRun = true", "if s.sent == len(s.buf) {\n		s.reset()"},
	{"detect: colour inside a token", detect, "spans = d.match(plain, at, spans)", "_ = plain"},
	{"detect: hyperlink targets", detect, "spans = d.match(raw, nil, spans)", ""},
	{"detect: escaped line breaks before a token", detect, "(c == 'n' || c == 'r' || c == 't')", "false"},
	{"detect: word boundaries", detect, "!r.MidWord && !startsWord(line, at, from) ||", ""},
	{"detect: a line of near misses is not searched forever", detect, "if rejects < maxRejects &&", "if"},
	{"detect: overlapping matches merge", detect, "last.end = max(last.end, s.end)", "_ = last"},
	{"context: placeholders are not secrets", context, "if placeholder.Match(v) || pathLike.Match(v) {", "if false {"},
	{"context: identifiers are not secrets", context, "return len(v) >= 12 && looksRandom(v)", "return true"},
	{"context: generated passwords", context, "if !codeLike.Match(v) && mixed(v) {", "if false {"},
	{"context: passwords of six characters", context, "case len(v) < 6 ||", "case len(v) <= 6 ||"},
	{"context: an escaped quote does not end a value", context, "if slashes > 0 && line[j+1] == c {", "if slashes > 0 || line[j+1] == c {"},
	{"context: '/' in a URL password", context, "end = lastAt //", "continue //"},
}

func main() {
	src, err := os.Getwd()
	check(err)
	work, err := os.MkdirTemp("", "mutants")
	check(err)
	defer os.RemoveAll(work)

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed int
		slots  = make(chan struct{}, max(1, runtime.NumCPU()/2))
	)
	report := func(bad bool, format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if bad {
			failed++
		}
		fmt.Printf(format+"\n", args...)
	}
	// A test that always fails would seem to catch everything.
	runTests := func(dir string) ([]byte, error) {
		cmd := exec.Command("go", "test", "-short", "-vet=off", "-failfast", "-timeout", "60s", "./internal/engine")
		cmd.Dir = dir
		return cmd.CombinedOutput()
	}
	if out, err := runTests(src); err != nil {
		fmt.Printf("the tests fail without any mutant:\n%s", out)
		os.RemoveAll(work)
		os.Exit(1)
	}
	for i, m := range mutants {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			dir := filepath.Join(work, fmt.Sprint(i))
			check(copyTree(src, dir))
			path := filepath.Join(dir, filepath.FromSlash(m.file))
			code, err := os.ReadFile(path)
			check(err)
			if n := strings.Count(string(code), m.old); n != 1 {
				report(true, "STALE     %s: %d matches in %s; update the mutant to the current code", m.breaks, n, m.file)
				return
			}
			check(os.WriteFile(path, []byte(strings.Replace(string(code), m.old, m.new, 1)), 0o600))
			out, err := runTests(dir)
			switch {
			case err == nil:
				report(true, "SURVIVED  %s: no test fails without it", m.breaks)
			case strings.Contains(string(out), "[build failed]"):
				report(true, "BROKEN    %s: the mutant does not compile\n%s", m.breaks, out)
			default:
				report(false, "caught    %s", m.breaks)
			}
		})
	}
	wg.Wait()
	if failed > 0 {
		fmt.Printf("%d of %d mutants need attention\n", failed, len(mutants))
		os.RemoveAll(work)
		os.Exit(1)
	}
	fmt.Printf("all %d mutants caught\n", len(mutants))
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if ext := filepath.Ext(path); ext != ".go" && ext != ".mod" && ext != ".sum" && ext != ".txt" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o644)
	})
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutants:", err)
		os.Exit(1)
	}
}
