// Package patterns holds mask-pipe's built-in detection rules.
//
// Rules are data: the table in builtins.go is the only place a key format is
// declared, and the tests derive generated samples, false-positive checks and
// leak checks from it. See docs/specs/002-pattern-library.md.
package patterns

import "regexp"

// Rule describes one way to recognise a secret within a single line.
type Rule struct {
	ID   string
	Name string

	// Keywords gate the rule: the matcher runs only on lines containing at
	// least one of them, compared case-insensitively. Empty means always run.
	Keywords []string

	// Exactly one of Regex and Find is set. Regexes must not use ^, $ or \b:
	// the engine resumes matching mid-line and checks boundaries itself.
	Regex *regexp.Regexp
	Group int // capture group holding the secret; 0 is the whole match
	Find  func(line []byte, emit func(start, end int))

	MidWord bool // allow the match to start inside a longer word
	EndWord bool // require the match to end at a word boundary

	// Context marks rules whose keyword is a label in front of the secret
	// ("password=") instead of a part of it ("ghp_"). An unfinished line is
	// held back differently for the two kinds.
	Context bool
	// SpaceSep marks Context rules whose label may be separated from the
	// secret by nothing but a space.
	SpaceSep bool

	// Hold, for rules whose keywords are ordinary words, returns where in an
	// unfinished line a secret begins or may be about to, or its length. It
	// takes the place of Keywords, Context and SpaceSep there.
	Hold func(line []byte) int

	// Examples and NonExamples are templates; see Expand.
	Examples    []string
	NonExamples []string

	Source   string // where the format is documented
	Verified string // date the format was last compared with Source
}

// PrivateKeyID names the multi-line private key detection. It is a state
// machine in internal/engine, not a Rule, because it spans lines.
const PrivateKeyID = "pem_private_key"

// NamedSecretID names the rule for labelled values. The engine applies it to
// name and value fields on separate lines as well.
const NamedSecretID = "named_secret"

// KnownValueID labels values passed with --secret-env.
const KnownValueID = "known_value"

// IDs returns every built-in ID that [builtin] in the config can switch.
func IDs() []string {
	ids := make([]string, 0, len(Builtins)+1)
	for _, r := range Builtins {
		ids = append(ids, r.ID)
	}
	return append(ids, PrivateKeyID)
}
