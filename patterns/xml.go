package patterns

import (
	"bytes"
	"regexp"
)

var (
	// xmlNotSecret matches values that settings files and page templates put
	// under a sensitive name: references, expressions, placeholders, colours.
	xmlNotSecret = regexp.MustCompile(`^(?:@[\w.+:\-]+/.*|@[a-z0-9._\-]+@|__[A-Z0-9_]+__|#?\{.*\}|\[\[[$*#~]\{.*|<\?.*\?>|<%.*%>|&\w+;|#[0-9A-Fa-f]{3,8})$`)
	// xmlHolders are the elements that hold a setting as their text. In others,
	// such as <string>, <li> and <label>, the text is mostly for people.
	xmlHolders = regexp.MustCompile(`(?i)^(?:property|entry|prop|param|parameter|setting|variable|env)$`)
)

// findXMLSecret finds a value in a tag that names it in another attribute, as
// in <add key="Password" value="…"/> and <entry key="password">…</entry>.
func findXMLSecret(line []byte, emit func(int, int)) { scanXML(line, emit) }

// holdXMLSecret returns where a value begins, or may be about to begin.
func holdXMLSecret(line []byte) int { return scanXML(line, func(int, int) {}) }

// scanXML looks at every tag once. It returns where the part begins that more
// input could turn into a secret, or the length of the line.
func scanXML(line []byte, emit func(int, int)) (open int) {
	for i := 0; i < len(line); {
		if line[i] != '<' || !isLetter(at(line, i+1)) {
			i++
			continue
		}
		tag := i + 1
		i = skipName(line, tag)
		if at(line, i) == ':' { // <ns:tag
			tag = i + 1
			i = skipName(line, tag)
		}
		element := line[tag:i]
		kind, named := harmless, 0 // what the attributes so far say, and where
		var label []byte           // the name that made it so
		control := false
		var found [][2]int // shown after all if type="submit" follows
		done := func() {
			for _, f := range found {
				if !control {
					emit(f[0], f[1])
				}
			}
			found = nil
		}
	attributes:
		for {
			if i >= len(line) {
				done()
				if kind != harmless {
					return named
				}
				return len(line)
			}
			switch c := line[i]; {
			case c == '<':
				done()
				break attributes // that was not a tag
			case c == '>':
				done()
				i++
				if kind == harmless || !xmlHolders.Match(element) || line[i-2] == '/' {
					break attributes
				}
				start, end, closed := xmlText(line, i)
				v := bytes.TrimRight(line[start:end], " \t")
				if !bytes.ContainsAny(v, " \t") && xmlSecret(v, label, kind) {
					emit(start, start+len(v))
				}
				if !closed {
					return i
				}
				i = end
				break attributes
			case !isNameChar(c):
				i++
				continue
			}
			start := i
			i = skipName(line, i)
			name := line[start:i]
			v := skipBlanks(line, i)
			if at(line, v) != '=' {
				continue
			}
			var end int
			v = skipBlanks(line, v+1)
			jsx := at(line, v) == '{' // value={form.password}
			v, end, i = xmlAttribute(line, v)
			switch value := line[v:end]; string(bytes.ToLower(name)) {
			case "name", "key":
				if k := classify(value, false); k > kind && !control {
					kind, named, label = k, i, value
				}
			case "type":
				switch string(bytes.ToLower(value)) {
				case "password":
					kind, named, label = strong, i, value
				case "submit", "button", "reset", "image", "checkbox", "radio":
					if bytes.EqualFold(element, []byte("input")) {
						kind, control = harmless, true // the value is a caption or a choice
					}
				}
			case "value":
				if !jsx && xmlSecret(value, label, kind) {
					found = append(found, [2]int{v, end})
				}
			}
		}
	}
	return len(line)
}

// xmlAttribute returns the extent of the attribute value at i and where to go
// on. Inside a JSON string its quotes are escaped.
func xmlAttribute(line []byte, i int) (start, end, next int) {
	start = i
	for at(line, start) == '\\' {
		start++
	}
	slashes := start - i
	c := at(line, start)
	if c != '"' && c != '\'' {
		for end = i; end < len(line) && line[end] > ' ' && line[end] != '>'; end++ {
		}
		return i, end, end
	}
	start++
	n := bytes.IndexByte(line[start:], c)
	if n < 0 {
		return start, len(line), len(line)
	}
	end, next = start+n, start+n+1
	for ; slashes > 0 && end > start && line[end-1] == '\\'; slashes-- {
		end--
	}
	return start, end, next
}

// xmlText returns the extent of the text at i up to the closing tag, without
// blanks in front. closed is false if the line ends before that.
func xmlText(line []byte, i int) (start, end int, closed bool) {
	i = skipBlanks(line, i)
	cdata := []byte("<![CDATA[")
	rest := line[i:]
	if bytes.HasPrefix(rest, cdata) {
		start = i + len(cdata)
		if n := bytes.Index(line[start:], []byte("]]>")); n >= 0 {
			return start, start + n, true
		}
		return start, len(line), false
	}
	n := bytes.IndexByte(rest, '<')
	switch {
	case n < 0:
		return i, len(line), false
	case n+1 == len(rest) || n == 0 && bytes.HasPrefix(cdata, rest):
		return i, i + n, false
	case rest[n+1] != '/':
		return i, i, true // other elements, not a value
	}
	return i, i + n, true
}

func xmlSecret(v, label []byte, k strength) bool {
	if k == harmless || len(v) == 0 || xmlNotSecret.Match(v) {
		return false
	}
	if bytes.ContainsFunc(v, func(r rune) bool { return r >= 0x80 }) {
		return false // text in another language, which may contain digits
	}
	return plausible(v, k, true, false) || k == strong && isPlainPassword(label, v)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
