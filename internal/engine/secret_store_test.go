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

// "aws ssm get-parameter-history" prints four more fields between the type and
// the value.
func TestValuesOfParameterHistory(t *testing.T) {
	e := New(defaults())
	const (
		json   = "  \"KeyId\": \"alias/aws/ssm\",\n  \"LastModifiedDate\": 1582154711.976,\n  \"LastModifiedUser\": \"arn:aws:iam::111222333444:user/jo\",\n  \"Description\": \"The \\\"main\\\" database\",\n"
		yaml   = "  KeyId: alias/aws/ssm\n  LastModifiedDate: '2026-12-29T09:49:15.865000-07:00'\n  LastModifiedUser: arn:aws:iam::111222333444:user/jo\n"
		inline = `"KeyId":"alias/aws/ssm","LastModifiedDate":"2026-12-29T09:49:15.865000-07:00","LastModifiedUser":"arn:aws:iam::111222333444:user/jo","Description":"The \"main\" database",`
	)
	for _, c := range []struct{ before, value, after string }{
		{"  \"Type\": \"SecureString\",\n" + json + "  \"Value\": \"", "plain words", "\",\n  \"Version\": 1\n"},
		{"  Type: SecureString\n" + yaml + "  Value: ", "plain words", "\n  Version: 1\n"},
		{`{"Name":"/x","Type":"SecureString",` + inline + `"Value":"`, "plain words", "\",\"Version\":1}\n"},
		{`{"Name":"/x","Type":"SecureString","LastModifiedDate":1582154711.976,"Value":"`, "plain words", "\",\"Version\":1}\n"},
		{`"{\"Type\":\"SecureString\",\"KeyId\":\"alias/aws/ssm\",\"Value\":\"`, "plain words", "\\\",\\\"Version\\\":1}\"\n"},
		{"  \"Type\": \"String\",\n" + json + "  \"Value\": \"plain\",\n", "", ""},
		{"  Name: token\n  Description: Kind of item\n  Value: identifier\n", "", ""},
		{"  Type: String\n" + yaml + "  Value: plain\n", "", ""},
		{`{"Name":"/x","Type":"String",` + inline + "\"Value\":\"plain\"}\n", "", ""},
		{"  \"Type\": \"SecureString\",\n" + json + "  \"Version\": 1\n  \"Value\": \"plain\"\n", "", ""},
	} {
		in, want := c.before+c.value+c.after, c.before
		if c.value != "" {
			want += "[REDACTED:named_secret]" + c.after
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

func TestCraftedParameterHistoryIsNotSlow(t *testing.T) {
	for _, unit := range []string{
		`"Type\":\"SecureString\",\"Description\":"\`, `"Type":"SecureString","Description":"\\`, `"Type\":\"SecureString\",\"Description\":\`, `"Type":"SecureString","KeyId":"",`, `"KeyId":"",`,
	} {
		for _, start := range []string{"", `"Type":"SecureString",`} {
			in := start + strings.Repeat(unit, 1<<17/len(unit))
			if d, slow := isSlow(t, in); slow {
				t.Errorf("%.60q... takes %v", in, d)
			}
		}
	}
}
