package engine

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/c12o-dev/mask-pipe/patterns"
)

// Display controls what replaces a secret.
type Display struct {
	// MaskChar, when set, draws the value as that character repeated instead
	// of the default "[REDACTED:<id>]" label.
	MaskChar string
	// ShowTail reveals up to this many final characters, never more than a
	// quarter of the value.
	ShowTail int
	// DryRun keeps the value and marks it instead.
	DryRun bool
	Color  bool
}

// maskWidth is fixed so that a mask does not reveal the length of the value.
const maskWidth = 8

var (
	jsonLabel  = regexp.MustCompile(`(\\*")\s*:\s*\[?\s*$`)
	jsonNumber = regexp.MustCompile(`^-?[0-9]+(?:\.[0-9]+)?$`)
)

// replacement returns what stands for line[from:sp.end]. A label in place of a
// JSON number gets quotes, because the line could not be parsed without them.
func (d *Detector) replacement(sp span, line []byte, from int, disp Display) string {
	r := d.render(sp.rule, line[from:sp.end], disp)
	if i := sp.rule - firstCustom; disp.DryRun || from != sp.start || i >= 0 && i < len(d.customs) && d.customs[i].Replacement != "" {
		return r
	}
	if !jsonNumber.Match(line[sp.start:sp.end]) {
		return r
	}
	if m := jsonLabel.FindSubmatch(line[max(0, sp.start-64):sp.start]); m != nil {
		return string(m[1]) + r + string(m[1])
	}
	return r
}

func (d *Detector) render(rule int, value []byte, disp Display) string {
	if rule == dropped {
		if disp.DryRun {
			rule = keyRule
		} else {
			return ""
		}
	}
	id := d.rules[rule].ID
	if disp.DryRun {
		if disp.Color {
			return "\x1b[31m" + string(value) + "\x1b[0m"
		}
		return "[MATCH:" + id + "]" + string(value) + "[/MATCH]"
	}

	var kept string // colour changes inside the value still apply after it
	if bytes.IndexByte(value, esc) >= 0 {
		for _, c := range colorRe.FindAll(value, -1) {
			kept += string(c)
		}
		value, _ = plainText(value)
	}

	tail := disp.ShowTail
	if i := rule - firstCustom; i >= 0 && i < len(d.customs) {
		c := d.customs[i]
		if c.Replacement != "" {
			return c.Replacement + kept
		}
		if c.ShowTail != nil {
			tail = *c.ShowTail
		}
	}
	shown := ""
	if rule != keyRule && id != patterns.KnownValueID {
		shown = lastRunes(value, tail)
	}
	if disp.MaskChar != "" {
		return strings.Repeat(disp.MaskChar, maskWidth) + shown + kept
	}
	if shown != "" {
		return "[REDACTED:" + id + " ..." + shown + "]" + kept
	}
	return "[REDACTED:" + id + "]" + kept
}

func lastRunes(v []byte, n int) string {
	n = min(n, utf8.RuneCount(v)/4)
	i := len(v)
	for ; n > 0; n-- {
		_, size := utf8.DecodeLastRune(v[:i])
		i -= size
	}
	return string(v[i:])
}
