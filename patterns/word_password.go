package patterns

import (
	"bytes"
	"regexp"
	"strings"
)

// A value that is a plain word is a secret only after the names below. There
// it is hidden even though it may be harmless: people do use such passwords.
// See the exception in docs/specs/002-pattern-library.md.

var (
	wordNames = []string{"password", "passwd", "pwd"}

	// wordValue is one or more words, as in letmein, Sunshine! and
	// correct-horse-battery-staple.
	wordValue = regexp.MustCompile(`^[A-Za-z]{2,}(?:[-_][A-Za-z]+)*[!?*]*$`)
	// identifier is a name in a program, such as newValue or SecretStr.
	identifier = regexp.MustCompile(`^[A-Z]?[a-z]+(?:[A-Z][a-z]+)+[A-Z]{0,4}$|^[a-z]+[A-Z]{1,4}$`)
	// aloneOrField is what follows a value, as opposed to the rest of a
	// sentence: the end of the line, or of a list entry, or another field.
	aloneOrField = regexp.MustCompile("^(?:\\\\?[\"'`]?[;,&}\\]]*\\s*$|[;,&}\\]]|\\s+(?:[\\w.\\-]+[\"']?\\s*[=:]|#|//|\\|))")

	helpColumn = regexp.MustCompile(`^\s{2,}\S`)

	// wordsOfNames occur in names of variables, fields and labels.
	wordsOfNames = []string{"pass", "pwd", "credential"}
	// notPasswords are words that programs print or write after "password".
	notPasswords = wordSet(`
		absent accept accepted active allow allowed already always argument ask authentication auto automatic
		bad base basic bcrypt blank bool boolean both byte bytes cannot change changed char check checking clear cleartext compat
		complete confirm confirmation confirmed contains correct created crypt current data default defined deleted denied deny
		description digest disable disabled done double edit email empty enable enabled encoded encrypted enter error exists
		expired expires external fail failed failure false field file files filtered find fixed flag float focus form format found from
		generate generated getenv getpass good hash hashed have help hidden hide hint hover ignore ignored incorrect info input
		instead integer interactive invalid keep keyring label ldap length less list locked login long manual mask masked
		match matched matches mismatch missing mixed must name never new none normal null number object okay old omitted
		only option optional other param parameter plain plaintext pointer policy present private prompt prompted protected provided
		random read redacted rejected remove removed removing required requires reset result return returned rotate rotated same
		saved scram secret secure self sensitive sent service should show skip skipped some stdin store stored str string
		strong success successful systemd test text that then this token true type undefined unchanged undef unknown unlocked unset
		update updated updating url used user username uuid valid validate validated value values varchar verified verify visible wait
		options flags function strings stringarray alone before after there takes disables
		nullable readonly unavailable unsupported unspecified pending configured managed modified unmodified aborted cancelled canceled
		longtext nvarchar sssd winbind process define split auth ok
		warning weak when will with without word wrong your
		and are can has not the was for use`)
)

func wordSet(s string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(s) {
		set[w] = true
	}
	return set
}

// wordPassword reports whether line[from:to] is a word that stands for a
// password. end is where the name in front of it ends.
func (s *namedScan) wordPassword(name []byte, end, from, to int, quoted bool) bool {
	v := s.line[from:to]
	if !isPlainPassword(name, v) {
		return false
	}
	if quoted {
		return true
	}
	between := s.line[end:from]
	before := at(s.line, end-len(name)-1) // ";" within a connection string
	if identifier.Match(v) && before != ';' || bytes.IndexByte(v, '_') >= 0 || bytes.IndexByte(between, ']') >= 0 ||
		before == '/' {
		return false // code, a CSS selector, or a path
	}
	if len(between) > 0 && len(bytes.TrimSpace(between)) == 0 && helpColumn.Match(s.line[to:]) {
		return false // --password strings   passwords to try
	}
	if string(between) == "=" || len(bytes.TrimSpace(between)) == 0 {
		return at(s.line, to) != ')' // password=word and --password word
	}
	return aloneOrField.Match(s.line[to:])
}

// isPlainPassword looks at the name and the value alone.
func isPlainPassword(name, v []byte) bool {
	if len(v) < 4 || len(v) > 128 || !wordValue.Match(v) || placeholder.Match(v) {
		return false
	}
	if !hasSuffixOf(strings.ReplaceAll(withoutSuffix(name), "_", ""), wordNames) {
		return false
	}
	word := strings.ToLower(strings.TrimRight(string(v), "!?*"))
	return !notPasswords[word] && !containsAny(word, wordsOfNames)
}

func hasSuffixOf(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func containsAny(s string, parts []string) bool {
	for _, x := range parts {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
