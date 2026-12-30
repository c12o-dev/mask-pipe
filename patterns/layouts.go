package patterns

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
)

// Layouts in which a secret follows its name without "=" or ":", or in which a
// fixed structure names it. Each finder has a hold function next to it.

// holdAt returns a Hold function: a secret begins, or may be about to, where
// group 1 of one of the expressions matches. They end in $.
func holdAt(exprs ...*regexp.Regexp) func([]byte) int {
	return func(line []byte) int {
		hold := len(line)
		for _, re := range exprs {
			if m := re.FindSubmatchIndex(line); m != nil {
				hold = min(hold, m[2])
			}
		}
		return hold
	}
}

// --- Discord ---

var discordOpen = regexp.MustCompile(`([MNO][A-Za-z0-9]{20,27}(?:\.[A-Za-z0-9_-]*){0,2})$`)

// findDiscordToken finds bot tokens. The first of their three parts is the
// base64 of the bot's ID, a number of 17 to 20 digits.
func findDiscordToken(line []byte, emit func(int, int)) {
	for i := 0; i+7 < len(line); i++ {
		if line[i] != '.' || line[i+7] != '.' {
			continue
		}
		start, end := i, i+8
		for start > 0 && i-start < 28 && isTokenChar(line[start-1]) {
			start--
		}
		for end < len(line) && isTokenChar(line[end]) {
			end++
		}
		if end-i-8 < 27 || !isTokenRun(line[i+1:i+7]) {
			continue
		}
		// Something such as "\n" or "%3D" may stand directly in front.
		for ; i-start >= 23; start++ {
			if isDiscordID(line[start:i]) {
				emit(start, end)
				i = end - 1
				break
			}
		}
	}
}

func isTokenChar(c byte) bool { return isWordByte(c) || c == '_' || c == '-' }

func isTokenRun(v []byte) bool {
	for _, c := range v {
		if !isTokenChar(c) {
			return false
		}
	}
	return true
}

func isDiscordID(v []byte) bool {
	id, err := base64.RawStdEncoding.DecodeString(string(v))
	if err != nil || len(id) < 17 || len(id) > 20 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// --- Japanese labels ---

const (
	wideBlank     = `[\s\x{3000}]*`
	japaneseLabel = `(?:((?:パスワード|パスフレーズ|暗証番号)(?:（[^）]{0,40}）|\([^)]{0,40}\))?\\?["'」』】]?` + wideBlank + `(?:[:：=＝]|は)` +
		`|[A-Za-z_.\-]{0,40}(?i:password|passwd|pwd)["']?` + wideBlank + `[：＝])` + wideBlank + `\\?["'「『]?)`
)

var (
	japanesePassword = regexp.MustCompile(japaneseLabel + `([!-~]+)`)
	japaneseOpen     = regexp.MustCompile(`(?:` + japaneseLabel + `)([!-~]*)$`)
	// japaneseAfter is what follows a password. After "SHA256で" or "8文字" it
	// was none.
	japaneseAfter = regexp.MustCompile(`^(?:$|["'\s\x{3000}。、」』】）]|です|を入力|でログイン)`)
	stringEnd     = regexp.MustCompile(`\\?["'](?:[,}\]]|$)`)
	japaneseCount = regexp.MustCompile(`^\s*(?:文字|桁|個|回|日|分|時|年|月|種類|バイト|ビット)`)
)

func findJapanesePassword(line []byte, emit func(int, int)) {
	for _, m := range japanesePassword.FindAllSubmatchIndex(line, -1) {
		start, end := m[4], m[5]
		if n := bytes.IndexAny(line[start:end], `"'`); n > 0 && isQuoteBefore(line, start) {
			end = start + len(bytes.TrimRight(line[start:start+n], `\`))
		}
		if m := stringEnd.FindIndex(line[start:end]); m != nil {
			end = start + m[0]
		}
		v, rest := line[start:end], line[end:]
		if start == end || !japaneseAfter.Match(bytes.TrimLeft(rest, `\`)) || japaneseCount.Match(rest) || aboutPassword.Match(v) {
			continue
		}
		if plausible(v, strong, false, false) || isPlainPassword([]byte("password"), v) {
			emit(start, end)
		}
	}
}

func holdJapanese(line []byte) int {
	if !bytes.ContainsFunc(line, func(r rune) bool { return r >= 0x3000 }) {
		return len(line)
	}
	if m := japaneseOpen.FindSubmatchIndex(line); m != nil {
		return m[4]
	}
	return len(line)
}

func holdCommand(line []byte) int {
	if bytes.Contains(line, []byte("sql")) || bytes.Contains(line, []byte("mariadb")) || bytes.Contains(line, []byte("ssh")) {
		return openCommand(line)
	}
	return len(line)
}

func isQuoteBefore(line []byte, i int) bool { return at(line, i-1) == '"' || at(line, i-1) == '\'' }

// --- Commands ---

const (
	// commandStart allows a path only into a bin directory: /var/lib/mysql is
	// an argument of other commands.
	commandStart = `(?:^|[\s"'` + "`" + `;|&(=])(?:[\w./\-]*/s?bin/)?`
	// argument separates arguments, also in ["mysqladmin", "-pPASSWORD"].
	argument = `(?:\s|["'],\s*["'])`
	// arguments passes over whole strings, which may contain ";" or "|".
	arguments = `(?:(?:"[^"]*"|'[^']*'|[^|;&"'])*?` + argument + `)??`

	mysqlCommand = commandStart + `(?:mysql(?:dump|admin|import|show|check|slap|sh)?|mariadb(?:-dump|-admin)?)(?:\.exe)?` + argument + arguments + `-p`
	sshCommand   = commandStart + `(?:sshpass\s(?:-[ve]+\s+)*-p|ssh-keygen\s` + arguments + `-[NP])\s*`
)

var (
	commandLabel = regexp.MustCompile(mysqlCommand + `|` + sshCommand)
	openCommand  = holdAt(regexp.MustCompile(`(?:` + mysqlCommand + `|` + sshCommand + `)("[^"]*|'[^']*|[^\s"']*)$`))
	// nextPhrase leads to the second passphrase of "ssh-keygen -p -P old -N new".
	nextPhrase  = regexp.MustCompile(`^["']?\s` + arguments + `-[NP]\s*`)
	portMapping = regexp.MustCompile(`^[0-9.:]*:[0-9]+(?:-[0-9]+)?(?:/\w+)?$|^[0-9]+-[0-9]+:[0-9-]+$`)
	portNumber  = regexp.MustCompile(`^[0-9]{2,5}$`)
	publishes   = regexp.MustCompile(`\s(?:run|create|psql)\s`)
)

// findCommandPassword finds passwords given to a command in a short option,
// such as "mysql -uroot -pPASSWORD". In "mysql -p db" the option has no value.
func findCommandPassword(line []byte, emit func(int, int)) {
	phrases := false
	for pos := 0; pos < len(line); {
		var m []int
		if phrases {
			m = nextPhrase.FindIndex(line[pos:])
		}
		if m == nil {
			phrases = false
			m = commandLabel.FindIndex(line[pos:])
		}
		if m == nil {
			return
		}
		phrases = phrases || bytes.Contains(line[pos:pos+m[1]], []byte("ssh-keygen"))
		start := pos + m[1]
		end := start
		if c := at(line, start); c == '"' || c == '\'' {
			start++
			for end = start; end < len(line) && line[end] != c; end++ {
			}
		} else {
			for end < len(line) && line[end] > ' ' && strings.IndexByte("\"'`;|&)", line[end]) < 0 {
				end++
			}
		}
		pos = max(end, start)
		// "docker run --name mysql -p3306:3306"
		if v := line[start:end]; len(v) >= 3 && !placeholder.Match(v) && !portMapping.Match(v) && !(portNumber.Match(v) && publishes.Match(line)) {
			emit(start, end)
		}
	}
}

// --- A name, a blank and a value ---

const (
	directive = `(?i)(?:^\s*|config\s+set\s+["']?|--)(?:requirepass|masterauth)["']?\s+["']?`
	sentence  = `(?i)\bpass(?:word|phrase)\s+(?:is|was)(?:\s+now)?(?:\s+set\s+to)?:?\s+["'` + "`" + `]?`
	generated = `(?i)password is generated for \S{1,100}:\s+`
	pairLabel = `^\s*(\w[\w.\-]*)(?: {2,}| +\| +)`
	column    = `(?:^|[\t ])["']?([\w.\-]+)["']?\t+`
)

var (
	// The expressions are slow, so they run only on lines with these words.
	redisWords    = [][]byte{[]byte("requirepass"), []byte("REQUIREPASS"), []byte("masterauth"), []byte("MASTERAUTH")}
	passwordWords = [][]byte{[]byte("assw"), []byte("ASSW"), []byte("assph"), []byte("ASSPH")}
	verbs         = [][]byte{[]byte("is"), []byte("IS"), []byte("Is"), []byte("was"), []byte("WAS"), []byte("Was")}

	directiveValue = regexp.MustCompile(directive + `([^\s"']+)(["']?\s*(?:$|#|["']))?`)
	sentenceValue  = regexp.MustCompile(sentence + "([^\\s\"'`]{6,})")
	generatedValue = regexp.MustCompile(generated + `(\S+)`)
	columnValue    = regexp.MustCompile(column)
	// aboutPassword matches what a sentence says about a password. It looks at
	// the whole value, since a random one may contain "md5".
	aboutPassword = regexp.MustCompile(`(?i)^(?:(?:base64|sha-?[0-9]+|md5|[bs]?crypt|argon2[id]{0,2}|pbkdf2|utf-?(?:8|16)|2fa|oauth2?|iso-?[0-9]+)(?:-[a-z0-9]+)*|[0-9]+-[a-z]+)$`)
	// measure is a time, a size or a duration, as lists of secrets show them.
	measure = regexp.MustCompile(`^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}.*|[0-9.,]+[A-Za-z%]{1,3}|[0-9]{1,5})$`)

	// pairValue is a name and a value alone on a line, as "vault kv get" and
	// the expanded display of psql print them.
	pairValue = regexp.MustCompile(pairLabel + `(\S+)\s*$`)
	algorithm = regexp.MustCompile(`(?i)sha(?:256|384|512)|pbkdf2|base64|oauth2|pkcs|x509`)
	// digitInside tells random characters from names such as PostgreSQL16.
	digitInside = regexp.MustCompile(`^[^.:,/]*[0-9][A-Za-z][^.:,/]*$`)
	// hexKey also covers digests, but the name says that it is a secret.
	hexKey   = regexp.MustCompile(`^[0-9a-f]{32,}$`)
	pairOpen = regexp.MustCompile(pairLabel + `(\S*)$`)

	spacedOpen = holdAt(regexp.MustCompile(directive+`(\S*)$`), regexp.MustCompile(sentence+`(\S*)$`), regexp.MustCompile(generated+`(\S*)$`))
	columnOpen = regexp.MustCompile(`(?:^|[\t ])["']?([\w.\-]+)["']?\t+([^\s]*)$`)
)

// findSpaced finds the value of requirepass and masterauth in a Redis
// configuration, of a name in front of a tab, and in "the password is ...".
func findSpaced(line []byte, emit func(int, int)) {
	if isSpoken(line) {
		findSpokenPassword(line, emit)
	}
	if bytes.IndexByte(line, '\t') >= 0 {
		findColumn(line, emit)
	}
	if m := secureText.FindSubmatchIndex(line); m != nil && !placeholder.Match(line[m[2]:m[3]]) {
		emit(m[2], m[3])
	}
	if m := pairValue.FindSubmatchIndex(line); m != nil {
		if classify(line[m[2]:m[3]], true) != harmless && isGenerated(line[m[4]:m[5]]) {
			emit(m[4], m[5])
		}
	}
}

// isGenerated asks for more than plausible does: in two columns there may also
// be types, versions, hosts and other names.
func isGenerated(v []byte) bool {
	if len(v) < 8 || placeholder.Match(v) || urlLike.Match(v) || pathLike.Match(v) || codeLike.Match(v) || algorithm.Match(v) {
		return false
	}
	return hexKey.Match(v) || mixed(v) || digitInside.Match(v) && hasUpper.Match(v) && hasLower.Match(v) || looksRandom(v) && (len(v) >= 20 || bytes.ContainsAny(v, "0123456789"))
}

func isSpoken(line []byte) bool {
	return hasAny(line, redisWords) || hasAny(line, passwordWords) && hasAny(line, verbs)
}

func hasAny(line []byte, words [][]byte) bool {
	return slices.ContainsFunc(words, func(w []byte) bool { return bytes.Contains(line, w) })
}

func findSpokenPassword(line []byte, emit func(int, int)) {
	for _, m := range directiveValue.FindAllSubmatchIndex(line, -1) {
		v := line[m[2]:m[3]]
		option := bytes.Contains(line[m[0]:m[2]], []byte("--"))
		if (m[4] >= 0 || option) && !placeholder.Match(v) && !notPasswords[strings.ToLower(string(v))] {
			emit(m[2], m[3])
		}
	}
	for _, m := range generatedValue.FindAllSubmatchIndex(line, -1) {
		emit(m[2], m[3])
	}
	for _, m := range sentenceValue.FindAllSubmatchIndex(line, -1) {
		v := line[m[2]:m[3]]
		if m[3] < len(line) && line[m[3]] > ' ' && strings.IndexByte("\"'`", line[m[3]]) < 0 {
			continue
		}
		if t := bytes.TrimRight(v, ".,;!?)"); bytes.ContainsAny(t, "0123456789") && !aboutPassword.Match(t) && plausible(t, strong, false, false) {
			emit(m[2], m[2]+len(t))
		}
	}
}

func findColumn(line []byte, emit func(int, int)) {
	for pos := 0; pos < len(line); {
		m := columnValue.FindSubmatchIndex(line[pos:])
		if m == nil {
			return
		}
		name, start := line[pos+m[2]:pos+m[3]], pos+m[1]
		if n := pos + m[3]; at(line, n) == '\t' && start == n+1 || start > n {
			pos = start - 1 // the tab may also stand in front of a name
		}
		end := len(line)
		if n := bytes.IndexByte(line[start:], '\t'); n >= 0 {
			end = start + n
		}
		v := bytes.TrimSpace(line[start:end])
		k := classify(name, true)
		if k == harmless || len(v) == 0 || bytes.IndexByte(v, ' ') >= 0 || k == weak && bytes.IndexByte(v, '/') >= 0 || measure.Match(v) {
			continue
		}
		whole := end == len(line) && len(bytes.TrimSpace(line[:start])) <= len(name)+2
		if plausible(v, k, false, false) || whole && isPlainPassword(name, v) {
			emit(start, start+len(v))
		}
	}
}

func holdSpaced(line []byte) int {
	hold := len(line)
	if isSpoken(line) {
		hold = spacedOpen(line)
	}
	if m := pairOpen.FindSubmatchIndex(line); m != nil && classify(line[m[2]:m[3]], true) != harmless {
		hold = min(hold, m[4])
	}
	if bytes.IndexByte(line, '\t') < 0 {
		return hold
	}
	if m := secureOpen.FindSubmatchIndex(line); m != nil {
		return min(hold, m[2])
	}
	if m := columnOpen.FindSubmatchIndex(line); m != nil && classify(line[m[2]:m[3]], true) != harmless {
		hold = min(hold, m[4])
	}
	return hold
}

// --- Laravel ---

const laravelLabel = `(?i)keys?\\?["']?\s*(?:=>|[=:])\s*\\?["']?`

var laravelOpen = regexp.MustCompile(laravelLabel + `(b(?:a(?:s(?:e(?:6(?:4(?::[A-Za-z0-9+/=]*)?)?)?)?)?)?)$`)

// --- PostgreSQL's password file ---

const pgpassFields = `^([^:\s]+):(?:\*|5432|5433|6432):([^:\s]*[^:\s0-9][^:\s]*):[^:\s]*[^:\s0-9][^:\s]*:`

var (
	pgpass     = regexp.MustCompile(pgpassFields + `((?:[^\s:\\]|\\.)+)\s*$`)
	pgpassOpen = regexp.MustCompile(pgpassFields + `(\S*)$`)
)

func findPgpass(line []byte, emit func(int, int)) {
	if m := pgpass.FindSubmatchIndex(line); m != nil && !placeholder.Match(line[m[6]:m[7]]) && string(line[m[2]:m[3]]) != "arn" {
		emit(m[6], m[7])
	}
}

func holdPgpass(line []byte) int {
	if m := pgpassOpen.FindSubmatchIndex(line); m != nil {
		return m[6]
	}
	return len(line)
}

// --- JSON Web Keys ---

var (
	jwkMember = regexp.MustCompile(`"(d|p|q|dp|dq|qi|k)\\?"\s*:\s*\\?"([A-Za-z0-9_-]{22,})\\?"`)
	jwkShared = regexp.MustCompile(`"kty\\?"\s*:\s*\\?"oct\\?"`)
)

// findJWK finds the private members of a key. Their names are single letters,
// so the value has to be as long and as mixed as one of a key.
func findJWK(line []byte, emit func(int, int)) {
	for _, m := range jwkMember.FindAllSubmatchIndex(line, -1) {
		v := line[m[4]:m[5]]
		need := 80
		switch string(line[m[2]:m[3]]) {
		case "d":
			need = 43
		case "k":
			if !jwkShared.Match(line) {
				continue
			}
			need = 22
		}
		if len(v) >= need && hasUpper.Match(v) && hasLower.Match(v) && bytes.ContainsAny(v, "0123456789") {
			emit(m[4], m[5])
		}
	}
}

// --- Values below their name ---

const historyName = `(?:KeyId|LastModifiedDate|LastModifiedUser|Description)`

var (
	netrcAbove    = regexp.MustCompile(`^\s*(?:machine\s+\S+|default|login\s+\S+|account\s+\S+)(?:\s+(?:login|account)\s+\S+)?\s*$`)
	netrcPassword = regexp.MustCompile(`^\s*password\s+(?:"([^"]+)"|([^\s"]\S*))\s*(?:#.*)?$`)
	// terraformSensitive and terraformType stand above "value" in the output of
	// "terraform output -json".
	terraformSensitive = regexp.MustCompile(`^\s*"sensitive"\s*:\s*true\s*,?\s*$`)
	typeField          = regexp.MustCompile(`^\s*"type"\s*:\s*"[^"]*"\s*,?\s*$`)
	terraformInline    = regexp.MustCompile(`"sensitive\\?"\s*:\s*true\s*,\s*(?:\\?"type\\?"\s*:\s*(?:\\?"[^"]*"|\[[^\]]*\])\s*,\s*)?`)
	// secureType and azureID stand above "Value" in what "aws ssm get-parameter"
	// and "az keyvault secret show" print.
	secureType = regexp.MustCompile(`^\s*"?Type"?\s*:\s*"?SecureString"?\s*,?\s*$`)
	azureID    = regexp.MustCompile(`^\s*"id"\s*:\s*"https://[\w.\-]+\.vault\.[\w.]+/secrets/[^"]*"\s*,?\s*$`)
	azureField = regexp.MustCompile(`^\s*"(?:kid|managed|name|tags)"\s*:\s*(?:null|true|false|\{\}|"[^"]*")\s*,\s*$|^\s*"tags"\s*:\s*\{\s*$|^\s*"file-encoding"\s*:\s*"[^"]*"\s*$|^\s*\},\s*$`)
	// historyField stands between the two in "aws ssm get-parameter-history".
	// Without quotes, a description is too common between names and values that
	// are no secrets.
	historyField = regexp.MustCompile(`^\s*(?:"` + historyName + `"|KeyId|LastModifiedDate|LastModifiedUser)\s*:\s*\S`)
	storeInline  = regexp.MustCompile(`"Type\\?"\s*:\s*\\?"SecureString\\?"\s*,\s*` +
		`(?:\\?"` + historyName + `\\?"\s*:\s*(?:"(?:[^"\\]|\\.)*"|\\"[^"]*"|[0-9.]+)\s*,\s*)*` +
		`|\.vault\.[\w.]+/secrets/[^"]*"\s*,\s*(?:"(?:kid|managed|name|tags)"\s*:\s*(?:null|true|false|\{[^{}]*\}|"[^"]*")\s*,\s*)*`)
	secretString = regexp.MustCompile(`"SecretString\\?"\s*:\s*|^\s*SecretString:\s+`)
	// secureText is the same as "aws --output text" prints it.
	secureText = regexp.MustCompile(`\tSecureString\t([^\t]+)`)
	secureOpen = regexp.MustCompile(`\tSecureString\t([^\t]*)$`)
	// maybeValue is what the beginning of a value field can look like.
	maybeValue = regexp.MustCompile(`(?i)^[\s{,]*["']?(?:v|va|val|valu|value["']?\s*(?::.*)?|p|pa|pas|pass|passw|passwo|passwor|password(?:\s.*)?)?$`)
)

// AnnouncesSecret reports whether the line says that a field below it is a
// secret: a line of .netrc in front of the password, a sensitive output of
// Terraform, or the kind or address of an entry in a secret store.
func AnnouncesSecret(line []byte) bool {
	line = line[:min(len(line), 1024)]
	switch at(bytes.TrimLeft(line, " \t"), 0) {
	case '"':
		return terraformSensitive.Match(line) || secureType.Match(line) || azureID.Match(line)
	case 'T':
		return secureType.Match(line)
	case 'm', 'd', 'l', 'a':
		return netrcAbove.Match(line)
	}
	return false
}

// KeepsAnnouncement reports whether the line may stand between such a line and
// the value.
func KeepsAnnouncement(line []byte) bool {
	return typeField.Match(line) || azureField.Match(line) || historyField.Match(line)
}

// NetrcPassword returns the extent of the value in "password VALUE".
func NetrcPassword(line []byte) (start, end int) {
	m := netrcPassword.FindSubmatchIndex(line)
	if m == nil {
		return 0, 0
	}
	start, end = max(m[2], m[4]), max(m[3], m[5])
	if placeholder.Match(line[start:end]) {
		return 0, 0
	}
	return start, end
}

// MayBeValue reports whether an unfinished line can become a value field.
func MayBeValue(line []byte) bool { return maybeValue.Match(line) }
