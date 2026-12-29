package engine

import (
	"strings"
	"testing"
)

func TestValuesOfSecretStores(t *testing.T) {
	e := New(defaults())
	const azure = "  \"id\": \"https://v.vault.azure.net/secrets/ab/1\",\n  \"kid\": null,\n  \"managed\": null,\n  \"name\": \"ab\",\n"
	const key = "  \"id\": \"https://v.vault.azure.net/keys/ab/1\",\n"
	for _, c := range []struct{ before, value, after string }{
		{"  \"Type\": \"SecureString\",\n  \"Value\": \"", "plain words", "\",\n  \"Version\": 1\n"},
		{"  Type: SecureString\n  Value: ", "plain words", "\n  Version: 1\n"},
		{"  Type: SecureString\n  Value: ", ">plain, \"words\"", " # note\n"},
		{"PARAMETER\tarn:x\ttext\t/x\tSecureString\t", "plain words", "\t1\n"},
		{azure + "  \"tags\": {},\n  \"value\": \"", "plain", "\"\n"},
		{azure + "  \"tags\": {\n    \"file-encoding\": \"utf-8\"\n  },\n  \"value\": \"", "plain", "\"\n"},
		{"  \"SecretString\": \"", "plain words", "\",\n"},
		{"  \"Type\": \"String\",\n  \"Value\": \"plain\",\n", "", ""},
		{key + "  \"value\": \"plain\"\n", "", ""},
		{"  \"SecretString\": \"string\",\n", "", ""},
	} {
		in, want := c.before+c.value+c.after, c.before
		id := "named_secret"
		if strings.Contains(in, "\t") {
			id = "spaced_secret"
		}
		if c.value != "" {
			want += "[REDACTED:" + id + "]" + c.after
		}
		if got := redact(t, e, in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		for i := range in {
			if got := redactIdle(t, e, in[:i], in[i:]); got != want {
				t.Errorf("pause at %d of %q\n got %q\nwant %q", i, in, got, want)
				break
			}
		}
	}
}

func TestCraftedSecretStoresAreNotSlow(t *testing.T) {
	for _, unit := range []string{
		`"SecretString\":`, `"Type\":\"SecureString\",\"Value\":\"`, `"Type\":\"SecureString\","Value":`, `"id":"https://v.vault.azure.net/secrets/a","value":"\`, `.vault.azure.net/secrets/a","tags":{},`,
	} {
		in := strings.Repeat(unit, 1<<17/len(unit))
		if d, slow := isSlow(t, in); slow {
			t.Errorf("%.40q... takes %v", in, d)
		}
	}
}
