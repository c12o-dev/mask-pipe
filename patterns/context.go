package patterns

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
)

// This file holds the rules that recognise a secret by the label in front of
// it. They have no distinctive prefix to rely on, so each candidate value also
// has to look like a value and not like code or prose.

var (
	envName     = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	placeholder = regexp.MustCompile(`(?i)^(?:\$\{.*|\$\(.*|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<.*|\{\{.*|%\(?\w*\)?[sdvq]|\[.*|\*+|x+|\.+|…|-+|_+|#+|` +
		`true|false|yes|no|on|off|null|nil|none|undefined|unset|empty|string|str|text|required|optional|redacted|hidden|masked|\(.*\))$`)
	pathLike   = regexp.MustCompile(`^(?:~|\.{1,2})?(?:/[A-Za-z0-9_.@-]+){2,}/?$`)
	urlLike    = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
	dottedName = regexp.MustCompile(`^[A-Za-z_]\w*(?:(?:\.|->|::)[A-Za-z_]\w*)+$`)
	digitsOnly = regexp.MustCompile(`^[0-9.,:-]+$`)
	lettersEtc = regexp.MustCompile(`^[A-Za-z_.:\-]+$`)
	smallHex   = regexp.MustCompile(`^-?0x[0-9A-Fa-f]{1,8}$`)
)

// Names are compared in lower case with "_" and "-" removed.
var (
	strongNames = []string{"password", "passwd", "passphrase", "passcode", "pwd"}
	weakNames   = []string{
		"secret", "token", "credential", "credentials", "xamzsignature",
		"accesskey", "apikey", "privatekey", "encryptionkey", "signingkey", "secretkey", "accountkey", "masterkey", "authkey",
	}
	// nameSuffixes may follow the sensitive word, as in DB_PASSWORD_PROD.
	nameSuffixes = []string{"prod", "production", "dev", "staging", "test", "live", "old", "new", "base", "b"}
	// Kinds of token that are positions or symbols, not secrets.
	harmlessTokens = []string{"next", "page", "continuation", "resume", "sort", "cancellation", "cancelation", "stop", "end", "start", "bos", "eos", "pad", "mask", "unk"}
)

// classify reports whether a name labels a secret, and whether it is one of the
// words that hardly ever mean anything else.
func classify(name []byte) (sensitive, strong bool) {
	n := strings.ReplaceAll(strings.ToLower(string(name)), "-", "_")
	n = strings.TrimRight(n, "0123456789")
	if i := strings.LastIndexByte(n, '_'); i > 0 && slices.Contains(nameSuffixes, n[i+1:]) {
		n = n[:i]
	}
	n = strings.ReplaceAll(n, "_", "")
	if n == "pwd" && !bytes.Contains(name, []byte("p")) || n == "oldpwd" {
		return false, false // the shell's working directory
	}
	for _, s := range strongNames {
		if strings.HasSuffix(n, s) {
			return true, true
		}
	}
	for _, s := range weakNames {
		if t, ok := strings.CutSuffix(n, s); ok {
			return !(s == "token" && slices.ContainsFunc(harmlessTokens, func(h string) bool { return strings.HasSuffix(t, h) })), false
		}
	}
	return false, false
}

func isNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// findNamed looks at every "=" and ":" and at the name in front of it, and at
// every "--name value".
func findNamed(line []byte, emit func(int, int)) {
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '-' && i+2 < len(line) && line[i+1] == '-' && (i == 0 || !isNameChar(line[i-1])) {
			end := i + 2
			for end < len(line) && isNameChar(line[end]) {
				end++
			}
			if end < len(line) && isBlank(line[end]) {
				value := end
				for value < len(line) && isBlank(line[value]) {
					value++
				}
				if value < len(line) && line[value] != '-' && line[value] != '=' {
					i = max(i, emitNamed(line, i+2, end, value, false, emit)-1)
				}
			}
			continue
		}
		if c != '=' && c != ':' {
			continue
		}
		value := i + 1
		if value < len(line) && (line[value] == '=' || line[value] == ':' || line[value] == '>') {
			if line[value] == c || c == ':' && line[value] == '>' {
				i++ // "==" compares and "::" qualifies a name
				continue
			}
			value++
		}
		end := i
		for end > 0 && isBlank(line[end-1]) {
			end--
		}
		adjacent := end == i && value == i+1
		for _, set := range []string{"]", "\"'`", "\\"} {
			if end > 0 && strings.IndexByte(set, line[end-1]) >= 0 {
				end--
			}
		}
		start := end
		for start > 0 && isNameChar(line[start-1]) {
			start--
		}
		for value < len(line) && isBlank(line[value]) {
			value++
			adjacent = false
		}
		i = max(i, emitNamed(line, start, end, value, adjacent && end == i && c == '=', emit)-1)
	}
}

// emitNamed emits the value at line[value:] if line[start:end] labels a secret.
// assign is set for "name=value" without spaces. It returns where to continue.
func emitNamed(line []byte, start, end, value int, assign bool, emit func(int, int)) int {
	name := bytes.TrimLeft(line[start:end], "-.")
	if len(name) == 0 {
		return 0
	}
	sensitive, strong := classify(name)
	if !sensitive || bytes.HasSuffix(bytes.ToLower(line[:start]), []byte("unexpected ")) {
		return 0
	}
	env := assign && envName.Match(name)
	from, to, quoted := valueAt(line, value, start, env)
	if to <= from || !plausible(line[from:to], env, quoted, strong) {
		return 0
	}
	emit(from, to)
	return to
}

// valueAt returns the extent of the value starting at i. env marks a shell-style
// NAME=value, whose value runs to the next space, or to the closing quote if
// the whole assignment is inside quotes, as in "NAME=value".
func valueAt(line []byte, i, nameStart int, env bool) (start, end int, quoted bool) {
	if i >= len(line) {
		return i, i, false
	}
	q := i
	escaped := line[q] == '\\' && q+1 < len(line)
	if escaped {
		q++
	}
	if c := line[q]; c == '"' || c == '\'' || c == '`' {
		start = q + 1
		for j := start; j < len(line); j++ {
			switch {
			case line[j] == '\\' && j+1 < len(line):
				if escaped && line[j+1] == c {
					return start, j, true
				}
				j++
			case line[j] == c:
				return start, j, true
			}
		}
		return start, len(line), true
	}
	if nameStart > 0 && env {
		if c := line[nameStart-1]; c == '"' || c == '\'' {
			if n := bytes.IndexByte(line[i:], c); n >= 0 {
				if line[i+n-1] == '\\' {
					n--
				}
				return i, i + n, false
			}
		}
	}
	stop := "\"'`,;&}<>"
	if env {
		stop = ""
	}
	end = i
	for end < len(line) && line[end] > ' ' && bytes.IndexByte([]byte(stop), line[end]) < 0 {
		end++
	}
	return i, end, false
}

func plausible(v []byte, env, quoted, strong bool) bool {
	if placeholder.Match(v) || pathLike.Match(v) {
		return false
	}
	if env {
		return len(v) >= 4
	}
	if v[0] == ':' || v[0] == '=' || urlLike.Match(v) || bytes.ContainsAny(v, " \t") {
		return false
	}
	if min := 8; len(v) < min && !(strong && len(v) >= 6) {
		return false
	}
	if !quoted && bytes.ContainsAny(v, "(){}[]<>$\\|") {
		return false
	}
	if !quoted && !strong {
		// "token = otherToken" and "secret=this.key=x" are code.
		if refers, _ := classify(v); refers || bytes.ContainsAny(bytes.TrimRight(v, "="), "=!?") || smallHex.Match(v) {
			return false
		}
	}
	if dottedName.Match(v) {
		return false
	}
	if digitsOnly.Match(v) {
		return strong && len(v) >= 8
	}
	if lettersEtc.Match(v) {
		return looksRandom(v)
	}
	return true
}

// looksRandom separates random letters from words and identifiers, which
// rarely mix a similar share of upper and lower case.
func looksRandom(v []byte) bool {
	upper, lower := 0, 0
	for _, c := range v {
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		}
	}
	return len(v) >= 12 && upper*4 >= len(v) && lower*4 >= len(v)
}

var portPath = regexp.MustCompile(`^[0-9]{1,5}(?:[/?#]|$)`)

// findURLPassword emits the password in "scheme://user:password@host". The
// password may itself contain "/" or "@".
func findURLPassword(line []byte, emit func(int, int)) {
	for pos := 0; pos < len(line); {
		n := bytes.Index(line[pos:], []byte("://"))
		if n < 0 {
			return
		}
		pos += n + 3
		start := pos
		for start < len(line) && line[start] > ' ' && strings.IndexByte(":/?#\"'`<>@[]", line[start]) < 0 {
			start++
		}
		if start == len(line) || line[start] != ':' {
			continue
		}
		start++
		pos = start
		token := line[start:]
		if n := bytes.IndexAny(token, " \t\"'`<>"); n >= 0 {
			token = token[:n]
		}
		authority := token
		if n := bytes.IndexAny(token, "/?#"); n >= 0 {
			authority = token[:n]
		}
		at := bytes.LastIndexByte(authority, '@')
		if at < 0 {
			if portPath.Match(token) {
				continue
			}
			// The password contains an unescaped "/", "?" or "#".
			if at = bytes.LastIndexByte(token, '@'); at < 0 {
				continue
			}
		}
		if at == 0 || at+1 >= len(token) || placeholder.Match(token[:at]) {
			continue
		}
		emit(start, start+at)
		pos = start + at
	}
}

var pemBase64Prefix = []byte("LS0tLS1CRUdJTi")

// findEncodedPrivateKey finds a base64-encoded PEM private key, the form
// Kubernetes Secrets use. Certificates share the prefix, so it decodes enough
// to read the block type.
func findEncodedPrivateKey(line []byte, emit func(int, int)) {
	for pos := 0; ; {
		n := bytes.Index(line[pos:], pemBase64Prefix)
		if n < 0 {
			return
		}
		start := pos + n
		end := start
		for end < len(line) && isBase64(line[end]) {
			end++
		}
		head := line[start:end]
		if len(head) > 80 {
			head = head[:80]
		}
		head = head[:len(head)/4*4]
		buf := make([]byte, base64.StdEncoding.DecodedLen(len(head)))
		k, _ := base64.StdEncoding.Decode(buf, head)
		if bytes.Contains(buf[:k], []byte("PRIVATE KEY")) {
			emit(start, end)
		}
		pos = end
	}
}

func isBase64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

func looksLikeCredential(v []byte) bool {
	return bytes.ContainsAny(v, "0123456789") && !bytes.Contains(v, []byte("://"))
}
