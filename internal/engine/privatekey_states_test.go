package engine

import (
	"bytes"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// TestPrivateKeyAllStates is a model checker for private keys. The states are
// those of the real engine between two lines, next to those of the spec below,
// and every state is continued with every kind of line until no new state
// appears. The result therefore holds for input of any length made of these
// kinds of line, also where a key is given up after 8 or 200 ordinary lines,
// which is out of reach for TestPrivateKeyAllSequences.
//
// What it does not cover: other kinds of line, \r\n, pauses, and lines cut by a
// limit.
func TestPrivateKeyAllStates(t *testing.T) {
	// Between lines that end in \n and are not cut by a limit, only key and
	// namedAbove have an effect. A new field may have to be part of the state.
	if n := reflect.TypeFor[Stream]().NumField(); n != 12 {
		t.Fatalf("Stream has %d fields; decide whether the new one belongs to checkedState", n)
	}
	type checkedState struct {
		key        keyState
		namedAbove bool
		spec       keySpec
	}
	type step struct {
		from checkedState
		line int
	}

	e := New(defaults())
	kinds := specLines()
	seen := map[checkedState]step{{}: {line: -1}}
	path := func(s checkedState) (names []string) {
		for at := seen[s]; at.line >= 0; at = seen[at.from] {
			names = append([]string{kinds[at.line].name}, names...)
		}
		return names
	}
	queue := []checkedState{{}}
	for len(queue) > 0 {
		from := queue[0]
		queue = queue[1:]
		for i, k := range kinds {
			var out bytes.Buffer
			s := e.NewStream(&out)
			s.key, s.namedAbove = from.key, from.namedAbove
			s.Write([]byte(k.text + "\n"))
			next := checkedState{key: s.key, namedAbove: s.namedAbove}
			var ok bool
			if next.spec, ok = from.spec.line(k, out.String()); !ok {
				names := append(path(from), k.name)
				t.Fatalf("after %d lines, with %+v:\n%s\nshows %q", len(names)-1, from.spec, inWords(names), out.String())
			}
			if _, known := seen[next]; !known {
				seen[next] = step{from, i}
				queue = append(queue, next)
			}
		}
		if len(seen) > 1_000_000 {
			t.Fatal("the states do not come to an end")
		}
	}
	t.Logf("%d states, %d transitions", len(seen), len(seen)*len(kinds))
}

// inWords joins a path of lines, counting repetitions.
func inWords(names []string) string {
	var parts []string
	for i, n := 0, 0; i < len(names); i += n {
		for n = 1; i+n < len(names) && names[i+n] == names[i]; n++ {
		}
		part := names[i]
		if n > 1 {
			part = fmt.Sprintf("%d x %s", n, part)
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, " -> ")
}

// keySpec is the section "Private keys" of docs/specs/005-engine.md: when a key
// is open, and so what may be shown. It judges the lines by what they are known
// to hold, where the engine has to recognise it.
type keySpec struct {
	open     bool
	material bool // some key material has been seen
	placed   bool // column is known
	column   int  // where the material of the key's lines begins
	width    int  // of the longest of the key's lines
	finished bool // a shorter line has ended the key's body
	ordinary int  // ordinary lines since the last of the key's lines
}

type specLine struct {
	name, text string
	shown      string // the output while no key is open
	hidden     string // the output if it is redacted in place
	mayVanish  bool
	begin, end bool
	material   bool // holds key material, or an END marker
	column     int  // where the material begins, and its width
	width      int
	inEntry    bool // the material stands within other text
}

// line returns the state after a line, and whether its output is allowed.
func (s keySpec) line(k specLine, out string) (keySpec, bool) {
	shown := out == k.shown+"\n"
	if k.begin {
		return keySpec{open: true, material: k.material}, shown
	}
	if !s.open {
		return s, shown
	}
	hidden := k.hidden != "" && out == k.hidden+"\n" || k.mayVanish && out == ""
	switch {
	case k.end && k.material:
		return keySpec{}, hidden
	case k.end:
		return keySpec{}, shown
	case k.text == "":
		return s, shown
	}
	allowed := shown
	if k.material && !(k.width < 40 && s.finished && shown) {
		if !k.inEntry || !s.placed || s.column == k.column || s.finished {
			return keySpec{
				open: true, material: true, placed: true, column: k.column,
				width: max(s.width, k.width), finished: k.width < s.width || k.width < 40,
			}, hidden
		}
		allowed = hidden // to be safe, but it does not keep the key open
	}
	s.ordinary++
	if !s.material && s.ordinary == 8 || s.ordinary == 200 {
		return keySpec{}, allowed
	}
	return s, allowed
}

func specLines() []specLine {
	rng := newRand()
	const (
		begin = "-----BEGIN PRIVATE KEY-----"
		end   = "-----END PRIVATE KEY-----"
		log   = "10:32 GET /health 200 (3 ms)"
		cert  = "-----BEGIN CERTIFICATE-----"
	)
	body, longer, short := b64(rng, 64), b64(rng, 76), b64(rng, 9)+"="
	inJSON := func(s string) string { return `{"log":"` + s + `\n","n":1}` }
	lines := []specLine{
		{name: "begin", text: begin, shown: label, begin: true},
		{name: "prefixed begin", text: "db | " + begin, shown: "db | " + label, begin: true},
		{name: "begin with body", text: "k=" + begin + `\n` + body, shown: "k=" + label, begin: true, material: true},
		{name: "mention", text: "no " + begin + " found!", shown: "no " + label + " found!", begin: true},
		{name: "mention with a path", text: "no " + begin + " /etc/nginx/ssl/private/server.key found", shown: "no " + label + ".key found", begin: true},
		{name: "end", text: end, shown: end, hidden: label, mayVanish: true, end: true, material: true},
		{name: "whole key", text: "k=" + begin + body + end + ";", shown: "k=" + label + ";", end: true},
		{name: "other block", text: cert, shown: cert, end: true},
		{name: "body", text: body, shown: body, hidden: label, mayVanish: true, material: true},
		{name: "prefixed body", text: "db | " + body, shown: "db | " + body, hidden: "db | " + label, mayVanish: true, material: true},
		{name: "JSON log", text: inJSON(body), shown: inJSON(body), hidden: inJSON(label), material: true, inEntry: true},
		{name: "short body", text: short, shown: short, hidden: label, mayVanish: true, material: true},
		{name: "logfmt body", text: `msg="` + body + `" pod=a`, shown: `msg="` + body + `" pod=a`, hidden: `msg="` + label + `" pod=a`, material: true, inEntry: true},
		{name: "lone word", text: "Successful", shown: "Successful", hidden: label, material: true},
		{name: "longer body", text: longer, shown: longer, hidden: label, mayVanish: true, material: true},
		{name: "log line", text: log, shown: log},
		{name: "secret's name", text: "- name: DB_PASSWORD", shown: "- name: DB_PASSWORD"},
		{name: "blank"},
	}
	for i, k := range lines {
		if m := regexp.MustCompile(`[A-Za-z0-9+/=]{9,}`).FindStringIndex(k.text); m != nil && k.material && !k.begin && !k.end {
			lines[i].column, lines[i].width = m[0], m[1]-m[0]
		}
	}
	return lines
}
