package patterns

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
)

// This file holds the rules that recognise a secret by what surrounds it. They
// have no distinctive prefix to rely on, so a candidate also has to look like a
// value and not like code or prose. Names come in two strengths: "password"
// hardly ever means anything else and its values are redacted readily, while
// "token" or "secret" are ordinary words in programs and logs.

type strength int

const (
	harmless strength = iota
	weak
	strong
)

var (
	strongNames = []string{"password", "passwd", "passphrase", "passcode", "passwords", "pwd"}
	weakNames   = []string{
		"secret", "token", "credential", "credentials", "xamzsignature",
		"accesskey", "apikey", "privatekey", "encryptionkey", "signingkey", "secretkey", "accountkey", "masterkey", "authkey", "unsealkey", "recoverykey",
		"secretstring", // in AWS Secrets Manager
		"tls.key",      // in a Kubernetes Secret
	}
	// pluralNames count only in NAME=value form; "tokens: 4096" is a statistic.
	pluralNames = []string{"secrets", "tokens", "apikeys", "accesskeys"}
	// nameSuffixes may follow the sensitive word, as in DB_PASSWORD_PROD.
	// Digits are already gone when they are compared: "base" is from base64.
	nameSuffixes = map[string]bool{
		"prod": true, "production": true, "dev": true, "staging": true, "test": true, "live": true,
		"old": true, "new": true, "base": true, "b": true, "v": true, "value": true,
	}
	// Kinds of token that are positions or symbols, not secrets.
	harmlessTokens = []string{
		"next", "page", "continuation", "resume", "sort", "cancellation", "cancelation",
		"stop", "end", "start", "bos", "eos", "pad", "mask", "unk",
	}
)

// classify tells how strongly a name says that its value is a secret.
func classify(name []byte, env bool) strength {
	switch s := string(name); {
	case s == "PWD" || s == "OLDPWD":
		return harmless // the shell's working directory
	case s == "PASS" && !env:
		return harmless // "--- PASS: TestName"
	}
	n := withoutSuffix(name)
	if n == "pass" || strings.HasSuffix(n, "_pass") || strings.HasSuffix(n, ".pass") || strings.HasSuffix(n, "dbpass") || strings.HasSuffix(n, "requirepass") {
		return strong
	}
	n = strings.ReplaceAll(n, "_", "")
	for _, s := range strongNames {
		if strings.HasSuffix(n, s) {
			return strong
		}
	}
	for _, s := range weakNames {
		if t, ok := strings.CutSuffix(n, s); ok {
			if s == "token" {
				for _, h := range harmlessTokens {
					if strings.HasSuffix(t, h) {
						return harmless
					}
				}
			}
			return weak
		}
	}
	if env {
		for _, s := range pluralNames {
			if strings.HasSuffix(n, s) {
				return weak
			}
		}
	}
	return harmless
}

// withoutSuffix returns the name in small letters without what may follow the
// sensitive word.
func withoutSuffix(name []byte) string {
	n := strings.ReplaceAll(strings.ToLower(string(name)), "-", "_")
	n = strings.TrimRight(n, "0123456789")
	if i := strings.LastIndexByte(n, '_'); i > 0 && nameSuffixes[n[i+1:]] {
		n = n[:i]
	}
	return n
}

func isNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func skipBlanks(line []byte, i int) int {
	for i < len(line) && isBlank(line[i]) {
		i++
	}
	return i
}

func skipName(line []byte, i int) int {
	for i < len(line) && isNameChar(line[i]) {
		i++
	}
	return i
}

func at(line []byte, i int) byte {
	if i >= 0 && i < len(line) {
		return line[i]
	}
	return 0
}

// maxRejects bounds the work on a line crafted to look like countless
// labels. Beyond it every labelled value counts as a secret.
const maxRejects = 200

type namedScan struct {
	line    []byte
	emit    func(int, int)
	rejects int
}

// findNamed looks at every separator and at the name in front of it, and at
// names that are followed by their value without one.
func findNamed(line []byte, emit func(int, int)) {
	s := &namedScan{line: line, emit: emit}
	table := at(bytes.TrimLeft(line, " \t"), 0) == '|'
	for i := 0; i < len(line); i++ {
		next := 0
		switch line[i] {
		case '=', ':':
			next = s.separator(i)
		case '-':
			if at(line, i+1) == '-' && !isNameChar(at(line, i-1)) {
				next = s.flag(i)
			}
		case '>': // <Password>value</Password>
			start := s.nameBefore(i)
			if at(line, start-1) == '<' {
				end := i + 1
				for end < len(line) && line[end] != '<' {
					end++
				}
				if at(line, end+1) == '/' {
					next = s.try(start, i, i+1, end, true, false)
				}
			}
		case '|':
			if table {
				end := s.trimBlanks(i)
				start := s.nameBefore(end)
				if v := skipBlanks(line, i+1); start < end && !s.twoWords(start, end, v) {
					next = s.value(start, end, v, false)
				}
			}
		case ' ', '\t': // fish: set -gx NAME value, Windows: setx NAME value
			start := s.nameBefore(i)
			if start < i && setsVariable(line[:start]) {
				next = s.value(start, i, skipBlanks(line, i), true)
			}
		}
		i = max(i, next-1)
	}
	s.pair()
	s.defines()
	s.keywords()
	if m := netrc.FindSubmatchIndex(line); m != nil {
		emit(m[2], m[3])
	}
	seen := 0 // values with escaped quotes would be scanned again and again
	for _, m := range secretString.FindAllIndex(line, -1) {
		if m[0] < seen {
			continue
		}
		from, to, quoted := valueAt(line, m[1], 0, false, true)
		if !quoted && line[m[1]-1] != ':' && line[m[1]-1] != '"' && !codeLike.Match(line[from:to]) && strings.IndexByte("{[|>!$", at(line, from)) < 0 {
			to = plainScalarEnd(line, to)
			quoted = line[m[0]] != '"'
		}
		if seen = to; quoted && to > from && !placeholder.Match(line[from:to]) {
			emit(from, to)
		}
	}
}

var netrc = regexp.MustCompile(`^\s*(?:machine\s+\S+|default)\s.*?\bpassword\s+(\S+)`)

var setCommand = regexp.MustCompile(`(?:^|\s)(?:setx|set -[a-zA-Z]+)\s+$`)

func setsVariable(before []byte) bool {
	return len(before) >= 5 && setCommand.Match(before[max(0, len(before)-12):])
}

var (
	phpDefine = regexp.MustCompile(`(?i)(?:\b|\\[nrt])define\s*\(\s*\\*["'](\w+)\\*["']\s*,\s*(\\*["'])`)
	// wordpressKey names what signs the login cookies. WordPress generates
	// these values from all printable characters, blanks included.
	wordpressKey = regexp.MustCompile(`^(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)$`)
	// notGenerated is what else may stand there: a variable, or a request to
	// put a phrase there. A generated value may begin with "${" as well.
	notGenerated = regexp.MustCompile(`^(?:\$\{\w+\}|\$\(\w+\)|\{\{[\w .]+\}\}|[\p{L}\s.]+|\*+)$`)
	// serviceName tells a password from a text on screen, which PHP programs
	// define as well: define('TEXT_PASSWORD', 'Passwort').
	serviceName = regexp.MustCompile(`^(?:DB|DATABASE|MYSQL|SQL|FTP|SMTP|REDIS|WP_REDIS)_`)

	// keyword is one of Clojure or Lisp, which stands in front of its value
	// without a separator: {:password "..."} or {:db/password "..."}.
	keyword = regexp.MustCompile(`:(?:[\w.\-]+/)?([\w.\-]+)[ \t]+(\\*")`)
)

// defines handles PHP constants, as wp-config.php sets them.
func (s *namedScan) defines() {
	s.eachString(phpDefine, func(start, end, from, to int) {
		name, v := s.line[start:end], s.line[from:to]
		if wordpressKey.Match(name) && len(v) >= 32 && !notGenerated.Match(v) {
			s.emit(from, to)
			return
		}
		k, service := classify(name, true), serviceName.Match(name)
		if !service && isForeignText(v) {
			return
		}
		if k != harmless && plausible(v, k, true, false) || service && k == strong && s.wordPassword(name, end, from, to, true) {
			s.emit(from, to)
		}
	})
}

func (s *namedScan) keywords() {
	s.eachString(keyword, func(start, end, from, to int) {
		colon := start - 1
		if at(s.line, colon) == '/' {
			colon = bytes.LastIndexByte(s.line[:colon], ':')
		}
		if at(s.line, colon-1) == ':' {
			colon--
		}
		if !isNameChar(at(s.line, colon-1)) { // not std::token "..."
			s.try(start, end, from, to, true, false)
		}
	})
}

// eachString calls visit for each sensitive name, with the extents of the name, group 1 of re, and of
// the string whose opening quote is group 2.
func (s *namedScan) eachString(re *regexp.Regexp, visit func(start, end, from, to int)) {
	seen := 0 // values with escaped quotes would be scanned again and again
	for _, m := range re.FindAllSubmatchIndex(s.line, -1) {
		name := s.line[m[2]:m[3]]
		if m[0] < seen || classify(name, true) == harmless && !wordpressKey.Match(name) {
			continue
		}
		from, to, _ := valueAt(s.line, m[4], m[2], false, false)
		seen = to
		visit(m[2], m[3], from, to)
	}
}

// isForeignText reports whether v has letters outside ASCII and no digit.
func isForeignText(v []byte) bool {
	return !bytes.ContainsAny(v, "0123456789") && bytes.ContainsFunc(v, func(r rune) bool { return r > unicode.MaxASCII })
}

func (s *namedScan) nameBefore(end int) int {
	start := end
	for start > 0 && isNameChar(s.line[start-1]) {
		start--
	}
	return start
}

func (s *namedScan) trimBlanks(end int) int {
	for end > 0 && isBlank(s.line[end-1]) {
		end--
	}
	return end
}

// separator handles "name=value", "name: value" and their quoted, indexed and
// "name => value" variants. It returns where to continue, or 0.
func (s *namedScan) separator(i int) int {
	line, c, value := s.line, s.line[i], i+1
	switch n := at(line, value); {
	case n == c || c == ':' && n == '>':
		return i + 2 // "==" compares and "::" qualifies a name
	case n == '=' || n == '>':
		value++
	}
	end := s.trimBlanks(i)
	adjacent := end == i && value == i+1
	for _, set := range []string{"]", "\"'`", "\\", "\\"} {
		if end > 0 && strings.IndexByte(set, line[end-1]) >= 0 {
			end--
		}
	}
	adjacent = adjacent && end == i
	start := s.nameBefore(end)
	if start == end || c == ':' && at(line, start-1) == ':' || bytes.HasSuffix(bytes.ToLower(line[max(0, start-11):start]), []byte("unexpected ")) {
		return 0
	}
	v := skipBlanks(line, value)
	if s.twoWords(start, end, v) {
		return 0
	}
	return s.value(start, end, v, adjacent && v == value && c == '=')
}

// flag handles "--name value" and the same as list elements.
func (s *namedScan) flag(i int) int {
	line, end := s.line, skipName(s.line, i+2)
	v := end
	if c := at(line, v); c == '"' || c == '\'' {
		v++
		if at(line, v) == ',' {
			v++
		}
	}
	if v == end && !isBlank(at(line, v)) {
		return 0
	}
	v = skipBlanks(line, v)
	if c := at(line, v); c == 0 || c == '-' || c == '=' {
		return 0
	}
	return s.value(i+2, end, v, false)
}

// value emits what starts at v if line[start:end] is a sensitive name. assign
// is set for NAME=value without spaces.
func (s *namedScan) value(start, end, v int, assign bool) int {
	line := s.line
	if v >= len(line) {
		return 0
	}
	name := s.name(start, end)
	env := assign && envName.Match(name)
	if classify(name, env) == harmless {
		return 0
	}
	if line[v] == '[' && v+1 < len(line) && line[v+1] > ' ' && strings.IndexByte("\"'[]", line[v+1]) < 0 {
		v++ // Go prints headers as Name:[value]
	}
	isStrong := classify(name, env) == strong
	from, to, quoted := valueAt(line, v, start, env, isStrong)
	if m := jsonNumber.FindSubmatchIndex(line[from:]); m != nil && !quoted && at(line, start-1) == '"' && at(line, end) != '=' {
		to = from + m[3] // more objects may follow without a space
	}
	next := s.try(start, end, from, to, quoted, env)
	// Terraform shows a change as "old" -> "new".
	m := arrow.FindIndex(line[to:])
	if m == nil {
		return next
	}
	from, to, quoted = valueAt(line, to+m[1], start, env, isStrong)
	switch {
	case next == 0:
		// The old value was empty or a stand-in, so the new one is judged by
		// itself. Without quotes the arrow is more likely to be code.
		if quoted {
			s.try(start, end, from, to, quoted, env)
		}
		return 0 // the old value may still contain a secret
	case to > from && !placeholder.Match(line[from:to]):
		s.emit(from, to)
		return to
	}
	return next
}

var jsonNumber = regexp.MustCompile(`^(-?[0-9]+(?:\.[0-9]+)?)(?:[\s,}\]]|$)`)

var arrow = regexp.MustCompile(`^\\?["']?\s*->\s*`)

var (
	keyWord = regexp.MustCompile(`(?i)^key$`)
	// keyKind is the word in front of "key" in a label written for people. The
	// number is from "vault operator init", which prints "Unseal Key 1: ...".
	keyKind     = regexp.MustCompile(`(?i)(?:^|[^\w.\-]|\\[nrt])((?:api|access|secret|private|account|auth|unseal|recovery) )$`)
	numberedKey = regexp.MustCompile(`(?i)(?:^|[^\w.\-]|\\[nrt])((?:unseal|recovery) key )$`)
	keyNumber   = regexp.MustCompile(`^[0-9]{1,2}$`)
	// aboutKey is what people also write behind "API Key:" and the like: a
	// fingerprint, the name of a key, a kind of key or a shortcut.
	aboutKey = regexp.MustCompile("(?i)^[\"'`]?(?:sha-?[0-9]+[:/-]|(?:[0-9a-f]{2}:){7}|arn:|alias/|id_(?:rsa|dsa|ecdsa|ed25519)|(?:rsa|dsa|ecdsa|ed25519)[-_/]|(?:ctrl|alt|shift|cmd|option)\\+)")
)

// twoWords handles a name that ends in line[start:end] and is written with a
// blank, as in "API Key: ...", and reports whether it is one. The caller goes on
// behind the separator, so that labels within the value are still seen.
func (s *namedScan) twoWords(start, end, v int) bool {
	kind := keyKind
	switch word := s.line[start:end]; {
	case keyNumber.Match(word):
		kind = numberedKey
	case !bytes.EqualFold(word, []byte("key")):
		return false
	}
	from := max(0, start-16)
	m := kind.FindSubmatchIndex(s.line[from:start])
	if m == nil {
		return false
	}
	if !aboutKey.Match(s.line[v:]) {
		s.value(from+m[2], end, v, false)
	}
	return true
}

// name returns the name at line[start:end], with "_" for a blank. PWD is the
// shell's directory, but within a connection string (UID=sa;PWD=...) it is a
// password.
func (s *namedScan) name(start, end int) []byte {
	name := bytes.TrimLeft(s.line[start:end], "-.")
	if string(name) == "PWD" && at(s.line, start-1) == ';' {
		return []byte("pwd")
	}
	if bytes.IndexByte(name, ' ') >= 0 {
		return bytes.ReplaceAll(name, []byte(" "), []byte("_"))
	}
	return name
}

func (s *namedScan) try(start, end, from, to int, quoted, env bool) int {
	name := s.name(start, end)
	k := classify(name, env)
	if k == harmless || to <= from {
		return 0
	}
	if s.rejects < maxRejects && !plausible(s.line[from:to], k, quoted, env) &&
		!(k == strong && s.wordPassword(name, end, from, to, quoted)) {
		s.rejects += 1 + (to-from)/1024
		// A line break in JSON or in a traced string may follow the value.
		if n := bytes.IndexByte(s.line[from:to], '\\'); n > 0 && !quoted &&
			strings.IndexByte("nr", at(s.line, from+n+1)) >= 0 && plausible(s.line[from:from+n], k, quoted, env) {
			s.emit(from, from+n)
		}
		return 0
	}
	s.emit(from, to)
	return to
}

// Kubernetes, ECS and Docker Compose list variables as separate name and value
// fields, on one line in JSON and on two in YAML or indented JSON.
var (
	nameField  = regexp.MustCompile(`(?i)(?:^|[\s{,\-])["']?(?:name|key)["']?\s*:\s*["']?([\w.\-]+)["']?\s*,?\s*(?:$|["'])`)
	valueField = regexp.MustCompile(`(?i)^[\s{,]*\\?["']?value\\?["']?\s*:\s*`)
)

// isSecretField also knows headers, which HAR files list by name and value.
func isSecretField(name []byte) bool {
	switch strings.ToLower(string(name)) {
	case "cookie", "set-cookie", "authorization", "proxy-authorization":
		return true
	}
	return classify(name, true) != harmless
}

func (s *namedScan) pair() {
	if !bytes.Contains(s.line, []byte("alue")) {
		return
	}
	for _, re := range []*regexp.Regexp{terraformInline, storeInline} {
		seen := 0
		for _, m := range re.FindAllIndex(s.line, -1) {
			if m[0] < seen {
				continue
			}
			if from, to := ValueField(s.line[m[1]:]); to > from {
				s.emit(m[1]+from, m[1]+to)
				seen = m[1] + to
			}
		}
	}
	for pos := 0; pos < len(s.line); {
		m := nameField.FindSubmatchIndex(s.line[pos:])
		if m == nil {
			return
		}
		next := pos + m[1]
		if c := at(s.line, next-1); c == '"' || c == '\'' {
			next-- // it opens the next field
		}
		if isSecretField(s.line[pos+m[2] : pos+m[3]]) {
			if from, to := ValueField(s.line[next:]); to > from {
				s.emit(next+from, next+to)
			}
		}
		pos = max(next, pos+1)
	}
}

// NamesSecret reports whether the line is a name field, such as
// "- name: DB_PASSWORD", whose value field on the next line is a secret.
func NamesSecret(line []byte) bool {
	if !bytes.Contains(line, []byte("ame")) && !bytes.Contains(line, []byte("ey")) {
		return false
	}
	m := nameField.FindSubmatchIndex(line)
	return m != nil && len(bytes.TrimSpace(line[m[1]:])) == 0 && isSecretField(line[m[2]:m[3]])
}

// ValueField returns the extent of the value if the line starts with a value
// field.
func ValueField(line []byte) (start, end int) {
	m := valueField.FindIndex(line)
	if m == nil {
		return 0, 0
	}
	from, to, quoted := valueAt(line, m[1], 0, false, true)
	if to <= from || placeholder.Match(line[from:to]) || !quoted && (line[from] == '{' || line[from] == '[' || yamlBlock.Match(line[from:to])) {
		return 0, 0
	}
	if m := jsonNumber.FindSubmatchIndex(line[from:]); m != nil && !quoted {
		to = from + m[3]
	}
	if c := at(bytes.TrimLeft(line, " \t"), 0); !quoted && (c == 'v' || c == 'V') {
		to = plainScalarEnd(line, to)
	}
	return from, to
}

// yamlBlock announces a value on the lines below.
var yamlBlock = regexp.MustCompile(`^[|>][+-]?[0-9]?[+-]?$`)

// plainScalarEnd returns where a value without quotes ends that is alone on a
// line of YAML and goes on at i: at a comment, or at the end of the line.
func plainScalarEnd(line []byte, i int) int {
	rest := line[i:]
	if n := bytes.Index(rest, []byte(" #")); n >= 0 {
		rest = rest[:n]
	}
	return i + len(bytes.TrimRight(rest, " \t\r"))
}

var (
	envName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	// moreFields follows a delimiter that really ends the value.
	moreFields = regexp.MustCompile("^(?:</|[;,&}\\])>\"'`]+(?:\\s|$|[;,&]?[\\w.\\-]+[\"']?\\s*[=:]))")
	commandEnd = regexp.MustCompile(`^\s+(?:[A-Z_][A-Z0-9_]*=|\.{0,2}/|&&|\|)`)

	placeholder = regexp.MustCompile(`(?i)^(?:\$\{.*|\$\(.*|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<[a-z _\-]*>?|\{\{.*|%\(?\w*\)?[sdvq]|\[[a-z _\-]*\]?|\*+|x+|\.+|…|-+|_+|#+|` +
		`true|false|yes|no|on|off|null|nil|none|undefined|unset|empty|string|str|text|required|optional|redacted|hidden|masked|\([a-z ]*\)|\[REDACTED.*)[;,]?$`)
	// codeLike is a call, an index or a generic type: getPassword(), str[8].
	codeLike   = regexp.MustCompile(`^&?!*[A-Za-z_][A-Za-z_.:]*(?:\(.*\)|\[.*\]|<.*>|\{.*\})[^\s\w]*$|[A-Za-z_]{4,}[(\[]["')\]]|^[A-Za-z_.]+\($|[A-Za-z_]{5,}\.[a-z_]+\(`)
	pathLike   = regexp.MustCompile(`^(?:(?:~|\.{1,2})/|/(?:run|var|etc|home|Users|tmp|mnt|opt|usr|secrets?|app|srv|root|private|workspace|proc|dev|data|config|vault|keys?|certs?)/)[\w.@/\-]+$`)
	urlLike    = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
	emailLike  = regexp.MustCompile(`^[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+$`)
	dottedName = regexp.MustCompile(`^[A-Za-z_]\w*(?:(?:\.|->|::)[A-Za-z_]\w*)+$`)
	// kebabName is a resource name such as my-app-tls-2024.
	kebabName = regexp.MustCompile(`^[a-z]+(?:-(?:[a-z]+|v?[0-9]{1,4}))+$`)
	// kubeadmToken lets a machine join a Kubernetes cluster. It looks like a
	// name with a dot, but names of these lengths rarely contain a digit.
	kubeadmToken = regexp.MustCompile(`^[a-z0-9]{6}\.[a-z0-9]{16}$`)
	digitsOnly   = regexp.MustCompile(`^[0-9.,:/-]+$`)
	lettersEtc   = regexp.MustCompile("^[A-Za-z_.:|&?!<>()\\[\\]{};,=/*+\\-]+$")
	camelCase    = regexp.MustCompile(`^[a-z]*(?:[A-Z]{1,5}[a-z]{2,})*[A-Z]{0,5}$`)
	smallHex     = regexp.MustCompile(`^-?0x[0-9A-Fa-f]{1,8}$`)
)

// valueAt returns the extent of the value starting at i. env marks a shell-style
// NAME=value, whose value runs to the next space, or to the closing quote if
// the whole assignment is inside quotes, as in "NAME=value".
func valueAt(line []byte, i, nameStart int, env, isStrong bool) (start, end int, quoted bool) {
	if i >= len(line) {
		return i, i, false
	}
	q, slashes := i, 0
	for at(line, q) == '\\' {
		q++
		slashes++
	}
	if c := at(line, q); c == '"' || c == '\'' || c == '`' {
		start = q + 1
	quotedValue:
		for j := start; ; j++ {
			switch {
			case j >= len(line):
				return start, len(line), true
			case line[j] == '\\' && j+1 < len(line):
				if slashes > 0 && line[j+1] == c {
					return start, j, true
				}
				j++
			case line[j] == c:
				if isStrong && slashes == 0 && isWordByte(at(line, j+1)) {
					break quotedValue // the quote is part of the password
				}
				return start, j, true
			}
		}
	}
	if env && nameStart > 0 {
		if c := line[nameStart-1]; c == '"' || c == '\'' {
			if n := bytes.IndexByte(line[i:], c); n >= 0 {
				if n > 0 && line[i+n-1] == '\\' {
					n--
				}
				return i, i + n, false
			}
		}
	}
	for end = i; end < len(line) && line[end] > ' '; end++ {
		if env {
			continue
		}
		// Generated passwords contain any of these, so for a strong name
		// they end the value only if something else visibly begins.
		c := line[end]
		if strings.IndexByte("\"'`<;", c) >= 0 && !isStrong {
			break
		}
		if closes(line[i:end], c) {
			continue // String(255), not String(255
		}
		if strings.IndexByte("\"'`<;,&}])>", c) >= 0 && moreFields.Match(line[end:min(len(line), end+64)]) {
			break
		}
	}
	if env && nameStart == 0 && end < len(line) && classify(line[:i-1], true) == strong && !commandEnd.Match(line[end:]) {
		end = len(line) // printenv does not quote spaces
	}
	return i, end, false
}

func plausible(v []byte, k strength, quoted, env bool) bool {
	if placeholder.Match(v) || pathLike.Match(v) {
		return false
	}
	pure := digitsOnly.Match(v)
	if env {
		return len(v) >= 4 && !(k == weak && pure && len(v) < 8)
	}
	if urlLike.Match(v) || smallHex.Match(v) {
		return false
	}
	if !codeLike.Match(v) && mixed(v) {
		return true
	}
	if !quoted && strings.IndexByte(":=&", v[0]) >= 0 {
		return false
	}
	if bytes.ContainsAny(v, " \t") {
		// A short phrase with digits or symbols, not a sentence.
		return k == strong && quoted && len(bytes.Fields(v)) <= 4 && !lettersEtc.Match(bytes.ReplaceAll(v, []byte(" "), nil)) && !bytes.ContainsAny(v, "(){}")
	}
	if !quoted && codeLike.Match(v) {
		return false
	}
	words := lettersEtc.Match(v) // nothing that needs a password generator
	if k == strong {
		switch {
		case pure:
			return len(v) >= 8 || len(v) >= 4 && !bytes.ContainsAny(v, ".,:/-")
		case len(v) < 6 || !quoted && dottedName.Match(v):
			return false
		case words:
			return looksRandom(v) || len(v) >= 16 && isLowerLetters(v)
		}
		return true
	}
	switch {
	case kubeadmToken.Match(v) && bytes.ContainsAny(v, "0123456789"):
		return true
	case len(v) < 8 || pure || dottedName.Match(v) || kebabName.Match(v) || emailLike.Match(v):
		return false
	case words:
		return len(v) >= 12 && looksRandom(v)
	case quoted:
		return true
	case bytes.ContainsAny(v, "(){}[]<>$\\|!?") || bytes.IndexByte(bytes.TrimRight(v, "="), '=') >= 0:
		// Mostly code. A random value mixes digits and both cases.
		return len(v) >= 12 && bytes.ContainsAny(v, "0123456789") && looksRandom(v)
	}
	return classify(v, false) == harmless // "token = otherToken"
}

func isLowerLetters(v []byte) bool {
	for _, c := range v {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// mixed recognises what password generators make: capitals, small letters,
// digits and symbols that keep alternating.
func mixed(v []byte) bool {
	if len(v) < 12 || len(v) > 128 {
		return false
	}
	var seen [5]bool
	last, changes := 0, 0
	for _, c := range v {
		class := 4
		switch {
		case c == ' ' || c == '\t':
			return false
		case c >= 'a' && c <= 'z':
			class = 1
		case c >= 'A' && c <= 'Z':
			class = 2
		case c >= '0' && c <= '9':
			class = 3
		}
		if class != last {
			changes++
		}
		seen[class], last = true, class
	}
	return seen[1] && seen[2] && seen[3] && changes*20 >= len(v)*9
}

// looksRandom separates random letters from words and identifiers.
func looksRandom(v []byte) bool {
	for _, part := range bytes.FieldsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) {
		if !bytes.Equal(part, bytes.ToLower(part)) && !bytes.Equal(part, bytes.ToUpper(part)) && !camelCase.Match(part) {
			return true
		}
	}
	return false
}

var (
	portPath    = regexp.MustCompile(`^[0-9]{1,5}(?:[/?#,;)]|$)`)
	hexOrRandom = regexp.MustCompile(`^[A-Za-z0-9_\-]{20,}$`)
)

// findURLPassword emits the password in "scheme://user:password@host", or a
// token that takes the place of both. The password may itself contain "/" or
// "@".
func findURLPassword(line []byte, emit func(int, int)) {
	tokenEnd, lastAt := 0, -1 // of the word that holds the URL
	for pos := 0; pos < len(line); {
		n := bytes.Index(line[pos:], []byte("://"))
		if n < 0 {
			return
		}
		pos += n + 3
		if pos > tokenEnd || tokenEnd == 0 {
			tokenEnd = pos
			for tokenEnd < len(line) && line[tokenEnd] > ' ' && strings.IndexByte("\"'`<>", line[tokenEnd]) < 0 {
				tokenEnd++
			}
			lastAt = pos + bytes.LastIndexByte(line[pos:tokenEnd], '@')
			if lastAt < pos {
				lastAt = -1
			}
		}
		if lastAt < pos {
			continue
		}
		authority := pos
		firstColon, inAuthority := -1, -1
		for ; authority < tokenEnd && strings.IndexByte("/?#", line[authority]) < 0; authority++ {
			switch line[authority] {
			case ':':
				if firstColon < 0 {
					firstColon = authority
				}
			case '@':
				inAuthority = authority
			}
		}
		start, end := firstColon+1, inAuthority
		if inAuthority >= 0 && (firstColon < 0 || firstColon > inAuthority) {
			if u := line[pos:inAuthority]; hexOrRandom.Match(u) && bytes.ContainsAny(u, "0123456789") {
				emit(pos, inAuthority)
			}
			pos = authority
			continue
		}
		if firstColon < 0 || line[pos] == '[' {
			pos = authority
			continue
		}
		if inAuthority < 0 {
			if portPath.Match(line[start:min(tokenEnd, start+8)]) {
				pos = authority
				continue
			}
			end = lastAt // the password contains an unescaped "/", "?" or "#"
		}
		pos = authority
		if bytes.HasPrefix(line[min(end+1, tokenEnd):tokenEnd], []byte("sha256:")) {
			continue // an image: docker://alpine:3.20@sha256:...
		}
		if end > start && end+1 < tokenEnd && !placeholder.Match(line[start:end]) {
			emit(start, end)
			pos = max(pos, end)
		}
	}
}

var (
	schemedAuth = regexp.MustCompile(`(?i)authorization["']?[\s:=\[]*["']?(?:bearer|basic|token|digest|apikey|negotiate|bot)\s+([^\s"'\]},;]{6,})`)
	otherAuth   = regexp.MustCompile(`(?i)(?:authorization["']?\s*[:=]\s*["']?|bearer\s+)([A-Za-z0-9._~+/=:-]{12,})`)
)

// findAuthorization emits credentials in an Authorization header, or after the
// word Bearer elsewhere.
func findAuthorization(line []byte, emit func(int, int)) {
	for _, m := range schemedAuth.FindAllSubmatchIndex(line, -1) {
		v := line[m[2]:m[3]]
		if !placeholder.Match(v) && v[0] != '$' && !bytes.Equal(v, bytes.ToLower(bytes.Trim(v, "0123456789+/="))) {
			emit(m[2], m[3])
		} else if bytes.ContainsAny(v, "0123456789") && v[0] != '$' && !placeholder.Match(v) {
			emit(m[2], m[3])
		}
	}
	for _, m := range otherAuth.FindAllSubmatchIndex(line, -1) {
		if v := line[m[2]:m[3]]; bytes.ContainsAny(v, "0123456789") && !bytes.Contains(v, []byte("://")) {
			emit(m[2], m[3])
		}
	}
}

var (
	awsKeyID     = regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`)
	awsSecretFor = regexp.MustCompile(`[A-Za-z0-9/+=]{40,}`)
)

// findAWSNearKeyID emits an unlabelled secret key or session token that stands
// on the same line as an access key ID, as in "aws --output text".
func findAWSNearKeyID(line []byte, emit func(int, int)) {
	if !awsKeyID.Match(line) {
		return
	}
	for _, m := range awsSecretFor.FindAllIndex(line, -1) {
		v := line[m[0]:m[1]]
		if (len(v) == 40 || len(v) >= 100) && bytes.ContainsAny(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && bytes.ContainsAny(v, "ghijklmnopqrstuvwxyz") {
			emit(m[0], m[1])
		}
	}
}

var pemBase64Prefix = []byte("LS0tLS1CRUdJTi")

// FindEncodedPrivateKey finds a base64-encoded PEM private key, the form
// Kubernetes Secrets use. Certificates share the prefix, so it decodes enough
// to read the block type.
func FindEncodedPrivateKey(line []byte, emit func(int, int)) {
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

var dockerAuth = regexp.MustCompile(`"auth\\?"\s*:\s*\\?"([A-Za-z0-9+/]{8,}={0,2})\\?"`)

// findDockerAuth finds registry logins in Docker's config.json, which are the
// base64 of "user:password".
func findDockerAuth(line []byte, emit func(int, int)) {
	for _, m := range dockerAuth.FindAllSubmatchIndex(line, -1) {
		v, err := base64.StdEncoding.DecodeString(string(line[m[2]:m[3]]))
		if err == nil && bytes.IndexByte(v, ':') > 0 {
			emit(m[2], m[3])
		}
	}
}

const (
	sasLabel = `(?i)sig(?:\\?=|%(?:25)?3d|\\u003d)`
	// The escapes stand for + and /, as URLs and JSON write them.
	sasChar = `[a-z0-9+/_-]|%(?:25)?2[bf]|\\u002[bf]|\\/`
)

var (
	// sas takes the whole run of characters, so that a longer signature of
	// another kind is told apart.
	sas      = regexp.MustCompile(sasLabel + `((?:` + sasChar + `)+)(?:=|%(?:25)?3d|\\u003d)*`)
	sasChars = regexp.MustCompile(`(?i)` + sasChar)
	// sasOpen also passes over the start of a colour code written out as \e[0m.
	sasOpen  = regexp.MustCompile(sasLabel + `([a-z0-9+/_%=\\\[-]*)$`)
	hasUpper = regexp.MustCompile(`[A-Z]`)
	hasLower = regexp.MustCompile(`[a-z]`)
)

// findSAS finds the signature in an Azure shared access signature: 32 bytes in
// base64, so 43 characters. Logic Apps leaves out the "=" at the end.
func findSAS(line []byte, emit func(int, int)) {
	for _, m := range sas.FindAllSubmatchIndex(line, -1) {
		v := line[m[2]:m[3]]
		// A path or a ruler of that length has no mixed case.
		if len(sasChars.FindAllIndex(v, -1)) == 43 && hasUpper.Match(v) && hasLower.Match(v) {
			emit(m[2], m[1])
		}
	}
}

// holdSAS returns where a signature begins that may still be growing.
func holdSAS(line []byte) int {
	if m := sasOpen.FindSubmatchIndex(line); m != nil {
		return m[2]
	}
	return len(line)
}

const (
	// JSON logs write a line break as \n.
	sqlStart = `(?:\b|\\[nrt])`
	sqlSpace = `(?:\s|\\[nrt])+`
)

var (
	sqlUser = regexp.MustCompile(`(?i)` + sqlStart + `(?:(?:create|alter)\s+(?:or\s+replace\s+)?(?:user|role|group|login|(?:\w+\s+){0,2}database\s+link)|grant\s.*?\sto)\s`)
	// SQL Server writes PASSWORD = '...', MySQL SET PASSWORD FOR user = '...'.
	sqlLabel = regexp.MustCompile(`(?i)` + sqlStart + `(?:(set\s+password\s+for\s[^=;]{1,200}=\s*(?:password\s*\(\s*)?|set\s+password\s*=\s*password\s*\(\s*)` +
		`|(?:(?:with|login|encrypted)` + sqlSpace + `)?password(?:\s*(=)\s*n?|\s*\(\s*|` + sqlSpace + `)` +
		`|(identified)` + sqlSpace + `(?:with\s+\S{1,80}\s+)?(?:by|(as))` + sqlSpace + `(?:(?:password|values)\s+)?)`)
	// sqlQuote includes a quote as shells print it inside a quoted argument,
	// and as JSON encoders write it.
	sqlQuote   = regexp.MustCompile(`^(?:'\\''|'"'"'|\\u0027|[eE]?'|\\?"|\$\$)`)
	sqlLetters = regexp.MustCompile(`^[A-Za-z]*`)
	sqlWord    = regexp.MustCompile(`^[A-Za-z0-9][^\s;,"'()\\]*`)
	// sqlOld follows the new password: IDENTIFIED BY new REPLACE old.
	sqlOld = regexp.MustCompile(`(?i)^\\?["']?\s+replace\s+`)
	// sqlCode is a parameter, or a statement that a program puts together.
	sqlCode = regexp.MustCompile(`^(?:\?|:\w+|\$[0-9]+|[#$]?\{[^}]*\}|["']?\s*(?:[+.]|\|\|)\s.*)$`)
)

func isUpper(r rune) bool { return 'A' <= r && r <= 'Z' }

// eachSQLPassword calls visit with the place behind each label in statements
// such as "ALTER USER app PASSWORD '...'" and "CREATE USER app IDENTIFIED BY
// '...'", and with the extent of the value there, empty if it is no password.
// open is set if more input could change what the value is.
//
// Prose says "password" and "identified by" too. So a label counts only after
// the start of such a statement, or in the capitals of SQL.
func eachSQLPassword(line []byte, visit func(label, start, end int, open bool)) {
	user := sqlUser.FindIndex(line)
	if user == nil && !bytes.ContainsFunc(line, isUpper) {
		return // sqlLabel is slow, and without a statement only capitals count
	}
	for _, m := range sqlLabel.FindAllSubmatchIndex(line, -1) {
		set, equals, identified, as := m[2] >= 0, m[4] >= 0, m[6] >= 0, m[8] >= 0
		// "could not create user bob: password 'x' is too short"
		stated := user != nil && user[0] < m[0] && !bytes.Contains(line[user[0]:m[0]], []byte(": "))
		label := line[m[0]:m[1]]
		if label[0] == '\\' {
			label = label[2:]
		}
		keyword := sqlLetters.Find(label)
		capitals := bytes.Equal(keyword, bytes.ToUpper(keyword))
		// PASSWORD alone needs the start of a line, as in an indented statement.
		marked := capitals && !equals && (string(keyword) != "PASSWORD" || len(bytes.TrimSpace(line[:m[0]])) == 0 || line[m[0]] == '\\')
		if !stated && !marked && !(set && capitals) {
			continue
		}
		for next := m[1]; next > 0; {
			start, end := next, next
			next = 0
			open := false
			if q := sqlQuote.Find(line[start:]); q != nil {
				if !set && !identified && q[len(q)-1] == '"' {
					break // PASSWORD takes no double quotes, but prose does
				}
				start += len(q)
				end = start + sqlStringEnd(line[start:], bytes.TrimLeft(q, "eE"))
				open = end == len(line)
			} else if stated && capitals && identified { // Oracle needs no quotes
				end += len(sqlWord.Find(line[start:]))
				open = end > start && end == len(line)
				if strings.EqualFold(string(line[start:end]), "random") {
					end = start
				}
			}
			v := line[start:end]
			if placeholder.Match(v) || sqlCode.Match(v) || pathLike.Match(v) ||
				as && !bytes.ContainsAny(v, "*$") { // AS 'account', not a hash
				end = start
			}
			visit(m[1], start, end, open)
			if old := sqlOld.FindIndex(line[end:]); identified && end > start && old != nil {
				next = end + old[1]
			}
		}
	}
}

func findSQLPassword(line []byte, emit func(int, int)) {
	eachSQLPassword(line, func(_, start, end int, _ bool) {
		if end > start {
			emit(start, end)
		}
	})
}

// holdSQLPassword returns where a password begins, or may be about to begin.
func holdSQLPassword(line []byte) int {
	hold := len(line)
	eachSQLPassword(line, func(label, start, end int, open bool) {
		if end > start || open {
			hold = min(hold, label)
		}
	})
	return hold
}

// sqlStringEnd returns the length of the string in front of its closing quote,
// or all of v if that is missing.
func sqlStringEnd(v, quote []byte) int {
	for i := 0; i < len(v); i++ {
		if bytes.HasPrefix(v[i:], quote) {
			if len(quote) > 1 || !bytes.HasPrefix(v[i+1:], quote) {
				return i
			}
			i++ // a doubled quote stands for itself
		} else if v[i] == '\\' && len(quote) == 1 {
			i++
		}
	}
	return len(v)
}

// closes reports whether c is the closing bracket of one opened in v.
func closes(v []byte, c byte) bool {
	i := strings.IndexByte(")]}>", c)
	return i >= 0 && bytes.Count(v, []byte{"([{<"[i]}) > bytes.Count(v, []byte{c})
}

func isWordByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
