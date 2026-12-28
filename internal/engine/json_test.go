package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

// JSON stays JSON when a number is redacted.
func TestRedactedNumbersKeepJSONValid(t *testing.T) {
	stars := defaults()
	stars.Display.MaskChar = "*"
	for in, want := range map[string]string{
		`{"password":12345678}`:                      `{"password":"[REDACTED:named_secret]"}`,
		`{"password": 12345678, "a": 1}`:             `{"password": "[REDACTED:named_secret]", "a": 1}`,
		`[{"password":12345678},{"password":87654}]`: `[{"password":"[REDACTED:named_secret]"},{"password":"[REDACTED:named_secret]"}]`,
		`{"a":{"password":12345678}}`:                `{"a":{"password":"[REDACTED:named_secret]"}}`,
		`{"password":[12345678]}`:                    `{"password":["[REDACTED:named_secret]"]}`,
		`{"m":"{\"password\":12345678}"}`:            `{"m":"{\"password\":\"[REDACTED:named_secret]\"}"}`,
		`{"password":"12345678"}`:                    `{"password":"[REDACTED:named_secret]"}`,
	} {
		if got := redact(t, New(defaults()), in); got != want || !json.Valid([]byte(got)) {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
		if got := redact(t, New(stars), in); !json.Valid([]byte(got)) || strings.Contains(got, "1234") {
			t.Errorf("--mask-char: %s became %s", in, got)
		}
	}
	const yaml = "password: 12345678"
	if got := redact(t, New(defaults()), yaml); got != "password: [REDACTED:named_secret]" {
		t.Errorf("%s became %s", yaml, got)
	}
}
