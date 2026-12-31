package patterns

import "regexp"

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// Formats marked betterleaks were checked against its MIT-licensed rule set;
// see THIRD_PARTY_NOTICES.md.
const (
	betterleaks = "https://github.com/betterleaks/betterleaks/blob/main/config/betterleaks.toml"
	checked     = "2026-12-26"
)

// prefixed builds a rule for a key that starts with a fixed, distinctive
// prefix. sample is the body as an Expand template.
func prefixed(id, name, expr, sample, source string, keywords ...string) Rule {
	return Rule{
		ID: id, Name: name, Keywords: keywords, Regex: re(expr),
		Examples: []string{
			"KEY=<<" + sample + ">>",
			"  \"key\": \"<<" + sample + ">>\",",
			"using <<" + sample + ">> for requests",
			`log\n<<` + sample + `>>\nnext`,
			"https://example.com/?k=<<" + sample + ">>&v=1",
		},
		NonExamples: []string{
			keywords[0],
			"prefix " + keywords[0] + " is reserved",
			keywords[0] + "<your-key>",
			keywords[0] + "...",
			"my" + keywords[0] + "name",
		},
		Source: source, Verified: checked,
	}
}

func with(r Rule, change func(*Rule)) Rule { change(&r); return r }

// Builtins lists the rules in priority order: where matches overlap, the
// earliest rule names the redaction.
var Builtins = []Rule{
	// --- Cloud platforms ---
	with(prefixed("aws_access_key", "AWS access key ID", `(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`, "AKIA{b32:16}",
		"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html", "AKIA", "ASIA", "ABIA", "ACCA"),
		func(r *Rule) {
			r.EndWord = true
			r.Examples = append(r.Examples, `"AccessKeyId": "<<ASIA{b32:16}>>"`)
			r.NonExamples = append(r.NonExamples, "AKIA{b32:40}", "XAKIA{b32:16}", "akia{lan:16}")
		}),
	{
		ID: "aws_secret_key", Name: "AWS secret access key or session token", Context: true, SpaceSep: true, MidWord: true,
		Keywords: []string{"secret_access_key", "secret access key", "secretaccesskey", "secret-access-key", "session_token", "sessiontoken", "security-token", "securitytoken"},
		Regex:    re(`(?i)(?:secret[_ -]?access[_ -]?key(?:\s*\[[^\]]*\])?|(?:aws|amz)?[_-]?(?:session|security)[_-]?token)(?:\\?["'])?\s*[=:>|\s]\s*\\?["']?([A-Za-z0-9/+=%]{40,})`),
		Group:    1,
		Examples: []string{
			"AWS_SECRET_ACCESS_KEY=<<{b64:40}>>",
			`export AWS_SECRET_ACCESS_KEY="<<{b64:40}>>"`,
			`        "SecretAccessKey": "<<{b64:40}>>",`,
			"aws_secret_access_key = <<{b64:40}>>",
			"AWS_SESSION_TOKEN=<<{b64:300}>>",
			`"SessionToken": "<<{b64:300}>>"`,
			"AWS Secret Access Key [None]: <<{b64:40}>>",
			"<SecretAccessKey><<{b64:40}>></SecretAccessKey>", "|  SecretAccessKey  |  <<{b64:40}>>  |", "set -gx AWS_SECRET_ACCESS_KEY <<{b64:40}>>",
			"https://b.s3.amazonaws.com/o?X-Amz-Security-Token=<<{an:120}>>&X-Amz-Date=1",
		},
		NonExamples: []string{
			"AWS_SECRET_ACCESS_KEY=", "AWS_SECRET_ACCESS_KEY=$SECRET", "secret_access_key: <40 characters>",
			"set aws_secret_access_key in ~/.aws/credentials", "sha1: {hex:40}",
		},
		Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html", Verified: checked,
	},
	{
		ID: "aws_secret_unlabelled", Name: "AWS secret next to an access key ID", Keywords: []string{"AKIA", "ASIA"}, Find: findAWSNearKeyID, MidWord: true, Context: true, SpaceSep: true,
		Examples: []string{
			"CREDENTIALS\tAKIA{b32:16}\t2026-12-26T10:00:00Z\t<<{b64:36}Gz1x>>", "AKIA{b32:16} <<{b64:36}Gz1x>>", "AKIA{b32:16},<<{b64:36}Gz1x>>",
			"id AKIA{b32:16} secret <<{b64:36}Gz1x>>", "ASIA{b32:16}\tsecret\t<<{b64:300}Gz>>",
		},
		NonExamples: []string{"AKIA{b32:16}", "AKIA{b32:16} {hex:40}", "{b64:40}", "AKIA {b64:40}", "AKIA{b32:16} sha256 {hex:64}"},
		Source:      "https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-output-format.html", Verified: checked,
	},
	// A long-term key begins with ABSK. A short-term key is a signed URL in
	// base64, always for bedrock.amazonaws.com.
	with(prefixed("aws_bedrock_key", "Amazon Bedrock API key", `ABSK[A-Za-z0-9+/]{109,269}={0,2}|bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/]{40,}={0,2}`, "ABSK{an:120}", betterleaks+", https://github.com/aws/aws-bedrock-token-generator-python/blob/main/aws_bedrock_token_generator/token_generator.py", "ABSK", "bedrock-api-key-"),
		func(r *Rule) {
			r.Verified = "2026-12-31"
			r.Examples = append(r.Examples, "export AWS_BEARER_TOKEN_BEDROCK=<<bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t{an:120}==>>",
				"using <<bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t{an:120}=>> now", "<<bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t{an:120}>>")
			r.NonExamples = append(r.NonExamples, "aws-bedrock-api-key-rotation", "bedrock-api-key-{hex:32}", "registry/bedrock-api-key-{hex:64}", "bedrock-api-key-service/src/main/java/com/example/bedrock/keys/Rotator.java")
		}),
	with(prefixed("google_api_key", "Google API key", `AIza[A-Za-z0-9_-]{35}`, "AIza{url:35}",
		"https://cloud.google.com/docs/authentication/api-keys", "AIza"), func(r *Rule) {}),
	prefixed("google_gemini_key", "Google Gemini API key", `AQ\.Ab8RN6[A-Za-z0-9_-]{44}`, "AQ.Ab8RN6{url:44}", betterleaks, "AQ.Ab8RN6"),
	prefixed("google_oauth", "Google OAuth token or client secret", `ya29\.[A-Za-z0-9_-]{30,}(?:\.[A-Za-z0-9_-]+)*|GOCSPX-[A-Za-z0-9_-]{28}`, "ya29.{url:120}",
		"https://developers.google.com/identity/protocols/oauth2", "ya29.", "GOCSPX-"),
	{
		ID: "azure_storage_key", Name: "Azure storage account key", Context: true, Keywords: []string{"=="},
		Regex: re(`(?i)key["']?\s*[=:]\s*["']?([A-Za-z0-9+/]{86}==)`), Group: 1, MidWord: true,
		Examples: []string{
			"AccountName=x;AccountKey=<<{b64:86}==>>;EndpointSuffix=core.windows.net",
			`"accountKey": "<<{b64:86}==>>"`, "AZURE_STORAGE_KEY=<<{b64:86}==>>", "key: <<{b64:86}==>>", "storage_access_key = '<<{b64:86}==>>'",
		},
		NonExamples: []string{"AccountKey=", "AccountKey=<key>", "key: value", "{b64:86}==", "publickey {b64:30}=="},
		Source:      "https://learn.microsoft.com/azure/storage/common/storage-configure-connection-string", Verified: checked,
	},
	{
		ID: "azure_sas", Name: "Azure shared access signature", MidWord: true,
		Keywords: []string{"sig=", `sig\=`, "sig%3d", "sig%253d", `sig\u003d`}, Find: findSAS, Hold: holdSAS,
		Examples: []string{
			`https://acct.blob.core.windows.net/c/f.txt?sv=2024-11-04&se=2027-01-01T00:00:00Z&sr=b&sp=r&sig=<<{an:20}%2B{an:20}%2F{an:1}%3D>>`,
			`https://acct.blob.core.windows.net/c?sv=2024-11-04&sig=<<{an:43}%3D>>&se=2027-01-01`,
			`"sv=2024-11-04&se=2027-01-01&sr=c&sp=r&sig=<<{b64:43}=>>"`,
			`SharedAccessSignature sr=ns.servicebus.windows.net%2Fq&sig=<<{an:21}%2b{an:21}%3d>>&se=1798761600&skn=send`,
			`BlobEndpoint=https://acct.blob.core.windows.net/;SharedAccessSignature=sv=2024-11-04&sp=rl&sig=<<{an:43}%3D>>`,
			`https://prod-01.westus.logic.azure.com/workflows/{hex:32}/triggers/manual/paths/invoke?sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=<<{url:43}>>`,
			`{"url":"https://acct.blob.core.windows.net/c/f?sv=2024-11-04\u0026sig=<<{an:43}%3D>>\u0026sp=r"}`,
			`<Url>https://acct.blob.core.windows.net/c/f?sv=2024-11-04&amp;sig=<<{an:43}%3D>>&amp;sp=r</Url>`,
			`GET /login?next=https%3A%2F%2Facct.blob.core.windows.net%2Fc%3Fsv%3D2024-11-04%26sig%3D<<{an:20}%252B{an:22}%253D>>%26sp%3Dr 302`,
			`SharedAccessSignature sr=contoso.servicebus.windows.net&sig=<<{al:30}{an:13}%3D>>&se=1798761600`,
			`{"url":"https://acct.blob.core.windows.net/c?sp=r\u0026sig\u003d<<{an:20}%2B{an:22}%3D>>\u0026sr\u003db"}`,
			`"token":"sr=x&sig=<<{an:10}\u002B{an:10}\/{an:10}\u002F{an:10}\u003d>>"`,
			`curl https://acct.blob.core.windows.net/c\?sp\=r\&sig\=<<{an:43}%3D>>\&sr\=b`,
			`next=%252Fc%253Fsp%253Dr%2526sig%253D<<{an:43}>>%2526sr%253Db`,
		},
		NonExamples: []string{
			`https://example.com/?sig=`,
			`https://acct.blob.core.windows.net/c?sv=2024-11-04&sig=REDACTED`,
			`sig=<signature>&se=2027-01-01`,
			`sig=$SIG`,
			`sig={hex:64}`,
			`sig={hex:40}`,
			`sig={b64:86}==`,
			`sig={an:43}/{b64:42}==`,
			`sig=MEUCIQ{b64:88}`,
			`func f(sig=default_signature_algorithm)`,
			`design={an:43}`,
			`sig=/usr/local/share/signatures/keys/release/ab`,
			`sig=-------------------------------------------`,
		},
		Source: "https://learn.microsoft.com/rest/api/storageservices/create-service-sas", Verified: "2026-12-28",
	},
	{
		ID: "azure_client_secret", Name: "Microsoft Entra client secret", Keywords: []string{"Q~"},
		Regex: re(`[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}`),
		Examples: []string{
			"AZURE_CLIENT_SECRET=<<{an:3}8Q~{an:34}>>", `"clientSecret": "<<{an:3}8Q~{an:34}>>"`, "secret <<{an:3}7Q~{an:33}>> created",
			"--password <<{an:3}8Q~{an:34}>>", "value: <<{an:3}8Q~{an:31}>>",
		},
		NonExamples: []string{"Q~", "8Q~", "abc8Q~short", "FAQ~something", "Q~{an:34}"},
		Source:      betterleaks, Verified: checked,
	},
	prefixed("digitalocean_token", "DigitalOcean token", `do[opr]_v1_[a-f0-9]{64}`, "dop_v1_{hex:64}",
		"https://docs.digitalocean.com/reference/api/create-personal-access-token/", "dop_v1_", "doo_v1_", "dor_v1_"),
	prefixed("cloudflare_token", "Cloudflare API token", `cf[ua]t_[A-Za-z0-9]{40}[a-f0-9]{8}|v1\.0-[a-f0-9]{24}-[a-f0-9]{146}`, "cfut_{an:40}{hex:8}", betterleaks, "cfut_", "cfat_", "v1.0-"),
	prefixed("heroku_key", "Heroku API key", `HRKU-AA[0-9A-Za-z_-]{58}`, "HRKU-AA{url:58}", betterleaks, "HRKU-AA"),
	prefixed("flyio_token", "Fly.io access token", `(?:FlyV1 )?fm[12][a-z]?_[A-Za-z0-9+/=_-]{100,}`, "fm2_{an:140}", betterleaks, "fm1", "fm2_"),
	prefixed("vercel_token", "Vercel token", `vc[kaprit]_[A-Za-z0-9_-]{56}`, "vcp_{url:56}", betterleaks, "vck_", "vca_", "vcp_", "vcr_", "vci_"),
	prefixed("supabase_key", "Supabase key", `sbp_[a-z0-9_-]{40}|sb_secret_[A-Za-z0-9_-]{31}`, "sb_secret_{url:31}", betterleaks, "sb_secret_", "sbp_"),
	prefixed("planetscale_token", "PlanetScale token", `pscale_(?:tkn|pw|oauth)_[A-Za-z0-9=._-]{32,64}`, "pscale_tkn_{an:43}", betterleaks, "pscale_tkn_", "pscale_pw_", "pscale_oauth_"),
	prefixed("neon_key", "Neon API key", `napi_[A-Za-z0-9]{64}`, "napi_{an:64}", betterleaks, "napi_"),
	prefixed("databricks_token", "Databricks token", `dapi[a-f0-9]{32}(?:-[0-9])?`, "dapi{hex:32}", betterleaks, "dapi"),

	// --- Source hosting and packages ---
	with(prefixed("github_token", "GitHub token", `gh[pour]_[A-Za-z0-9]{36,}|ghs_[A-Za-z0-9._-]{36,}`, "ghp_{an:36}",
		"https://docs.github.com/authentication/keeping-your-account-and-data-secure/about-authentication-to-github", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
		func(r *Rule) {
			r.Examples = append(r.Examples, "GITHUB_TOKEN=<<ghs_{d:7}_eyJ{url:80}.eyJ{url:200}.{url:342}>>", "https://x-access-token:<<ghs_{an:36}>>@github.com/o/r")
		}),
	prefixed("github_pat", "GitHub fine-grained token", `github_pat_[A-Za-z0-9_]{80,}`, "github_pat_{an:22}_{an:59}",
		"https://docs.github.com/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens", "github_pat_"),
	with(prefixed("gitlab_token", "GitLab token", `gl(?:pat|rtr?|jsrt|dt|cbt|ptt|ft|wt|soat|agent|oas|imt|ffct|hcat)-[A-Za-z0-9_.-]{20,}|GR1348941[A-Za-z0-9_-]{20}`, "glpat-{url:20}",
		"https://docs.gitlab.com/security/tokens/", "glpat-", "glrt-", "gldt-", "glcbt-", "glptt-", "glft-", "glsoat-", "glagent-", "gloas-", "glimt-", "glffct-", "GR1348941",
		"glrtr-", "gljsrt-", "glwt-", "glhcat-"),
		func(r *Rule) {
			r.Verified = "2026-12-29"
			r.Examples = append(r.Examples, "runner <<glrtr-{url:60}.01.{lan:9}>> online", "using <<glwt-{url:20}>> now", "using <<glhcat-{url:20}>> now", "using <<gljsrt-eyJ{url:33}.eyJ{url:120}.{url:43}>> now")
		}),
	prefixed("npm_token", "npm token", `npm_[A-Za-z0-9]{36}`, "npm_{an:36}", "https://docs.npmjs.com/about-access-tokens", "npm_"),
	prefixed("pypi_token", "PyPI token", `pypi-[A-Za-z0-9_-]{50,}`, "pypi-AgEIcHlwaS5vcmc{url:150}", "https://pypi.org/help/#apitoken", "pypi-"),
	prefixed("rubygems_key", "RubyGems key", `rubygems_[a-f0-9]{48}`, "rubygems_{hex:48}", "https://guides.rubygems.org/api-key-scopes/", "rubygems_"),
	prefixed("dockerhub_token", "Docker Hub token", `dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,32}`, "dckr_pat_{url:27}", betterleaks, "dckr_pat_", "dckr_oat_"),
	// cmVmdGtu is "reftkn" in base64, the start of a reference token.
	with(prefixed("jfrog_key", "JFrog Artifactory key", `AKCp[A-Za-z0-9]{68,70}|cmVmdGtu[A-Za-z0-9]{56}`, "AKCp{an:69}", betterleaks, "AKCp", "cmVmdGtu"),
		func(r *Rule) {
			r.Verified = "2026-12-31"
			r.Examples = append(r.Examples, "using <<cmVmdGtuOjAx{an:52}>> now", "curl -H 'X-JFrog-Art-Api: <<cmVmdGtuOjAx{an:52}>>'")
			r.NonExamples = append(r.NonExamples, "cmVmdGtuOjAx", "{an:20}cmVmdGtu{an:80}")
		}),

	// --- Payments and commerce ---
	with(prefixed("stripe_key", "Stripe key", `(?:[spr]k_(?:live|test|prod)_|sk_org_(?:live|test)_|whsec_)[A-Za-z0-9]{24,}`, "sk_live_{an:99}",
		"https://docs.stripe.com/keys", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "k_prod_", "whsec_", "sk_org_live_", "sk_org_test_"),
		func(r *Rule) {
			r.Verified = "2026-12-31"
			r.Examples = append(r.Examples, "STRIPE_WEBHOOK_SECRET=<<whsec_{an:32}>>", "STRIPE=<<rk_live_{an:24}>>", "using <<sk_org_live_{an:99}>> now", "STRIPE=<<sk_org_test_{an:24}>>")
			r.NonExamples = append(r.NonExamples, "disk_test_{an:24}", "disk_org_test_{an:24}", "sk_org_live_id")
		}),
	with(prefixed("shopify_token", "Shopify token", `shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32,}|shp(?:rt|sb|tka|ua)_[A-Za-z0-9]{32,}`, "shpat_{hex:32}", "https://github.com/Shopify/cli/blob/main/packages/app/src/cli/services/app-security-engine/rules/secret-rules.ts", "shpat_", "shpca_", "shppa_", "shpss_",
		"shprt_", "shpsb_", "shptka_", "shpua_"),
		func(r *Rule) {
			r.Verified = "2026-12-29"
			r.Examples = append(r.Examples, "using <<shprt_{an:32}>> now", "using <<shpsb_{an:32}>> now", "using <<shptka_{an:32}>> now", "using <<shpua_{an:32}>> now", "using <<shpat_{hex:48}>> now")
			r.NonExamples = append(r.NonExamples, "shptka_theme_access_password_from_the_environment")
		}),
	prefixed("square_token", "Square token", `sq0(?:atp|csp)-[A-Za-z0-9_-]{22,60}`, "sq0atp-{url:22}", betterleaks, "sq0atp-", "sq0csp-"),

	// --- AI services ---
	prefixed("anthropic_key", "Anthropic key", `sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{80,}`, "sk-ant-api03-{url:93}AA", "https://docs.claude.com/en/api/admin-api/apikeys/get-api-key", "sk-ant-"),
	with(prefixed("openai_key", "OpenAI key", `sk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}`, "sk-proj-{url:74}T3Blb{an:0}kFJ{url:74}",
		"https://platform.openai.com/docs/api-reference/authentication", "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-None-", "T3BlbkFJ"),
		func(r *Rule) {
			r.NonExamples = append(r.NonExamples, "sk-learn-contrib", "task-proj-{an:50}")
		}),
	prefixed("huggingface_token", "Hugging Face token", `(?:hf|api_org)_[A-Za-z0-9]{34,}`, "hf_{al:34}", "https://huggingface.co/docs/hub/security-tokens", "hf_", "api_org_"),
	prefixed("groq_key", "Groq key", `gsk_[A-Za-z0-9]{52}`, "gsk_{an:52}", betterleaks, "gsk_"),
	prefixed("xai_key", "xAI key", `xai-[A-Za-z0-9_-]{70,120}`, "xai-{an:80}", betterleaks, "xai-"),
	prefixed("openrouter_key", "OpenRouter key", `sk-or-v1-[a-f0-9]{64}`, "sk-or-v1-{hex:64}", betterleaks, "sk-or-v1-"),
	prefixed("perplexity_key", "Perplexity key", `pplx-[A-Za-z0-9]{48}`, "pplx-{an:48}", betterleaks, "pplx-"),
	prefixed("replicate_token", "Replicate token", `r8_[A-Za-z0-9]{37}`, "r8_{an:37}", betterleaks, "r8_"),
	prefixed("nvidia_key", "NVIDIA API key", `nvapi-[A-Za-z0-9_-]{60,70}`, "nvapi-{url:64}", betterleaks, "nvapi-"),
	prefixed("pinecone_key", "Pinecone key", `pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63}`, "pcsk_{an:6}_{an:63}", betterleaks, "pcsk_"),
	prefixed("langsmith_key", "LangSmith key", `lsv2_(?:pt|sk)_[a-fA-F0-9]{32}_[a-fA-F0-9]{10}`, "lsv2_pt_{hex:32}_{hex:10}", betterleaks, "lsv2_pt_", "lsv2_sk_"),
	prefixed("langfuse_key", "Langfuse secret key", `sk-lf-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}`, "sk-lf-{hex:8}-{hex:4}-{hex:4}-{hex:4}-{hex:12}", betterleaks, "sk-lf-"),
	prefixed("wandb_key", "Weights & Biases key", `wandb_v1_[A-Za-z0-9_]{77}`, "wandb_v1_{an:77}", betterleaks, "wandb_v1_"),

	// --- Messaging and mail ---
	prefixed("slack_token", "Slack token", `xox[abceoprsd](?:\.xox[bp])?-[A-Za-z0-9/+%-]{20,}|xapp-[0-9]-[A-Za-z0-9-]{20,}`, "xoxb-{d:12}-{d:13}-{an:24}", "https://docs.slack.dev/authentication/tokens/",
		"xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxe-", "xoxe.xox", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xapp-"),
	{
		ID: "slack_webhook", Name: "Slack webhook URL", Keywords: []string{"hooks.slack.com"},
		Regex: re(`hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9+/]{40,})`), Group: 1,
		Examples: []string{
			"https://hooks.slack.com/services/<<T{AN:8}/B{AN:10}/{an:24}>>", `curl -d x 'https://hooks.slack.com/services/<<T{AN:8}/B{AN:10}/{an:24}>>'`,
			"url: https://hooks.slack.com/triggers/<<T{AN:8}/{d:13}/{an:32}>>", `"webhook":"https://hooks.slack.com/services/<<T{AN:8}/B{AN:10}/{an:24}>>"`,
			"POST https://hooks.slack.com/workflows/<<T{AN:8}/A{AN:10}/{d:18}/{an:24}>> 200",
		},
		NonExamples: []string{"https://hooks.slack.com/", "https://hooks.slack.com/services/T000/B000/XXX", "hooks.slack.com/services", "https://hooks.slack.com.example/services/x", "see hooks.slack.com/docs"},
		Source:      "https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/", Verified: checked,
	},
	{
		ID: "discord_webhook", Name: "Discord webhook URL", Keywords: []string{"/webhooks/"},
		Regex: re(`discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/[0-9]{17,20}/([A-Za-z0-9_-]{60,})`), Group: 1,
		Examples: []string{
			"https://discord.com/api/webhooks/{d:18}/<<{url:68}>>", "https://discordapp.com/api/webhooks/{d:18}/<<{url:68}>>",
			"https://ptb.discord.com/api/v10/webhooks/{d:19}/<<{url:68}>>", `"hook": "https://discord.com/api/webhooks/{d:18}/<<{url:68}>>"`,
			"DISCORD=https://discord.com/api/webhooks/{d:18}/<<{url:68}>>",
		},
		NonExamples: []string{"https://discord.com/api/webhooks/", "https://discord.com/api/webhooks/123/abc", "/webhooks/github", "discord.com/webhooks", "https://example.com/webhooks/{d:18}/{url:68}"},
		Source:      "https://discord.com/developers/docs/resources/webhook", Verified: checked,
	},
	{
		ID: "telegram_token", Name: "Telegram bot token", Keywords: []string{":AA", "%3AAA"},
		Regex: re(`(?:bot)?([0-9]{8,10}(?::|%3[Aa])AA[A-Za-z0-9_-]{33})`), Group: 1,
		Examples: []string{
			"TELEGRAM=<<{d:10}:AA{url:33}>>", `"bot": "<<{d:9}:AA{url:33}>>"`, "using <<{d:10}:AA{url:33}>> now", "bot: <<{d:10}:AA{url:33}>>", "('<<{d:10}:AA{url:33}>>')",
			"https://api.telegram.org/bot<<{d:10}:AA{url:33}>>/sendMessage", "GET /bot<<{d:10}%3AAA{url:33}>>/getMe 200",
		},
		NonExamples: []string{"12:AA", "00:AA:BB:CC:DD:EE", "{d:10}:AAA", "a:AA{url:33}", "{d:3}:AA{url:33}", "robot{d:10}:AA{url:33}"},
		Source:      "https://core.telegram.org/bots/api#authorizing-your-bot", Verified: checked,
	},
	prefixed("sendgrid_key", "SendGrid key", `SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,}`, "SG.{url:22}.{url:43}", "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys", "SG."),
	{
		ID: "twilio_key", Name: "Twilio API key SID", Keywords: []string{"twilio"}, EndWord: true,
		Regex: re(`SK[0-9a-f]{32}`),
		Examples: []string{
			"TWILIO_API_KEY=<<SK{hex:32}>>", "twilio key <<SK{hex:32}>>", `"twilio": "<<SK{hex:32}>>"`, "twilio: { sid: '<<SK{hex:32}>>' }", "https://api.twilio.com/Keys/<<SK{hex:32}>>.json",
		},
		NonExamples: []string{"twilio SK", "twilio SKU-1234", "SK{hex:32}", "twilio SK{hex:40}", "twilio DESK{hex:32}"},
		Source:      "https://www.twilio.com/docs/iam/api-keys", Verified: checked,
	},
	prefixed("brevo_key", "Brevo key", `xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}`, "xkeysib-{hex:64}-{an:16}", betterleaks, "xkeysib-"),
	prefixed("resend_key", "Resend key", `re_[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}`, "re_{b58:8}_{b58:24}", betterleaks, "re_"),

	// --- Infrastructure and developer tools ---
	prefixed("vault_token", "HashiCorp Vault token", `hv[sbr]\.[A-Za-z0-9_-]{24,300}`, "hvs.{url:95}", "https://developer.hashicorp.com/vault/docs/concepts/tokens", "hvs.", "hvb.", "hvr."),
	{
		ID: "terraform_token", Name: "HCP Terraform token", Keywords: []string{".atlasv1."},
		Regex: re(`[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}`),
		Examples: []string{
			`token = "<<{an:14}.atlasv1.{an:67}>>"`, "TFE=<<{an:14}.atlasv1.{an:67}>>", "using <<{an:14}.atlasv1.{an:60}>>", `"t":"<<{an:14}.atlasv1.{an:67}>>"`, "x: <<{an:14}.atlasv1.{an:67}>>",
		},
		NonExamples: []string{".atlasv1.", "a.atlasv1.b", "{an:14}.atlasv1.short", "atlasv1", "{an:14}.atlasv2.{an:67}"},
		Source:      betterleaks, Verified: checked,
	},
	prefixed("pulumi_token", "Pulumi token", `pul-[a-f0-9]{40}`, "pul-{hex:40}", betterleaks, "pul-"),
	prefixed("doppler_token", "Doppler token", `dp\.(?:pt|st|ct|sa|scim|audit)(?:\.[a-z0-9_-]{2,35})?\.[A-Za-z0-9]{40,44}`, "dp.pt.{an:43}", "https://docs.doppler.com/reference/auth-token-formats", "dp.pt.", "dp.st.", "dp.ct.", "dp.sa.", "dp.scim.", "dp.audit."),
	prefixed("onepassword_token", "1Password service account token", `ops_eyJ[A-Za-z0-9+/_-]{100,}={0,3}`, "ops_eyJ{an:300}", "https://developer.1password.com/docs/service-accounts/", "ops_eyJ"),
	prefixed("age_secret_key", "age secret key", `AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{58,}`, "AGE-SECRET-KEY-1{AN:58}", "https://age-encryption.org/v1", "AGE-SECRET-KEY-"),
	// "tailscale lock sign" appends a signature and a private key to an auth key.
	with(prefixed("tailscale_key", "Tailscale key", `tskey-(?:[a-z]+-)?k?[A-Za-z0-9]{8,24}-[A-Za-z0-9]{20,40}(?:--TL(?:[A-Za-z0-9+/-]|%(?:25)?2[BbFf]|\\/|\\u002[BbFf])+)?`, "tskey-auth-k{an:9}CNTRL-{an:32}", "https://tailscale.com/docs/reference/key-prefixes, https://github.com/tailscale/tailscale/blob/main/tka/sig.go", "tskey-"),
		func(r *Rule) {
			r.Verified = "2026-12-31"
			r.Examples = append(r.Examples, "signed: <<tskey-auth-k{an:9}CNTRL-{an:32}--TL{b64:180}-{b64:86}>>",
				`"key":"<<tskey-auth-k{an:9}CNTRL-{an:32}--TL{an:90}\/{an:89}-{an:40}\u002B{an:45}>>"`, "/up?k=<<tskey-auth-k{an:9}CNTRL-{an:32}--TL{an:90}%2F{an:89}-{an:40}%2B{an:45}>>&v=1")
		}),
	prefixed("grafana_token", "Grafana token", `glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|glc_[A-Za-z0-9+/]{40,}={0,2}`, "glsa_{an:32}_{hex:8}", "https://grafana.com/docs/grafana/latest/administration/service-accounts/", "glsa_", "glc_"),
	with(prefixed("sentry_token", "Sentry token", `sntry[csmu]_(?:[A-Za-z0-9+/=_]|%(?:25)?(?:2[BbFf]|3[Dd])|\\/|\\u00(?:2[BbFf]|3[Dd])){40,}|sntry[ai]_[a-f0-9]{64,}|sntryh_[A-Za-z0-9_-]{43,}`, "sntryu_{hex:64}", "https://docs.sentry.io/security-legal-pii/security/token-formats/", "sntrys_", "sntryu_",
		"sntrym_", "sntryc_", "sntryh_", "sntrya_", "sntryi_"),
		func(r *Rule) {
			r.Verified = "2026-12-29"
			r.Examples = append(r.Examples, "using <<sntrym_{b64:120}==_{b64:43}>> now", "using <<sntryc_{b64:60}=_{b64:43}>> now", "using <<sntryh_{url:43}>> now", "using <<sntrya_{hex:64}>> now", "using <<sntryi_{hex:64}>> now",
				"/setup?code=<<sntryc_{b58:20}%2F{b58:60}%3D_{b58:42}%2B>>&s=1", "next=%2Fx%3Ft%3D<<sntrys_{b58:20}%252B{b58:60}%253D_{b58:43}>>%26s%3D1", `"/x?t=<<sntrys_{b58:20}\/{b58:60}\u003d_{b58:42}\u002B>>"`)
			r.NonExamples = append(r.NonExamples, "sntrya_replace_with_your_token_from_the_settings_page_of_your_account")
		}),
	prefixed("newrelic_key", "New Relic key", `NRAK-[A-Z0-9]{27}|NRII-[A-Za-z0-9_-]{32}`, "NRAK-{AN:27}", "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/", "NRAK-", "NRII-"),
	prefixed("dynatrace_token", "Dynatrace token", `dt0[a-z][0-9]{2}\.[A-Z0-9a-z]{24}\.[A-Z0-9a-z]{64}`, "dt0c01.{AN:24}.{AN:64}", "https://docs.dynatrace.com/docs/manage/identity-access-management/access-tokens-and-oauth-clients/access-tokens", "dt0c01.", "dt0s"),
	prefixed("posthog_key", "PostHog personal key", `phx_[A-Za-z0-9_-]{41,49}`, "phx_{an:43}", betterleaks, "phx_"),
	prefixed("circleci_token", "CircleCI token", `CCI(?:PAT|PRJ)_[A-Za-z0-9]{22}_[a-f0-9]{40}`, "CCIPAT_{an:22}_{hex:40}", betterleaks, "CCIPAT_", "CCIPRJ_"),
	prefixed("buildkite_token", "Buildkite token", `bk(?:ua|aa|aj|ar|ct|pt|pat|ps)_[A-Za-z0-9_-]{40,}`, "bkua_{hex:40}", betterleaks, "bkua_", "bkaa_", "bkaj_", "bkar_", "bkct_", "bkpt_", "bkpat_", "bkps_"),
	prefixed("sonar_token", "SonarQube token", `sq[uap]_[a-f0-9]{40}`, "squ_{hex:40}", "https://docs.sonarsource.com/sonarqube-server/latest/user-guide/managing-tokens/", "squ_", "sqp_", "sqa_"),
	prefixed("postman_key", "Postman key", `PMAK-[a-f0-9]{24}-[a-f0-9]{34}`, "PMAK-{hex:24}-{hex:34}", betterleaks, "PMAK-"),
	prefixed("sourcegraph_token", "Sourcegraph token", `sgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}`, "sgp_{hex:16}_{hex:40}", betterleaks, "sgp_"),
	prefixed("docker_swarm_token", "Docker Swarm token", `SWM(?:TKN|KEY)-1-[A-Za-z0-9+/-]{40,}`, "SWMTKN-1-{lan:50}-{lan:25}", betterleaks, "SWMTKN-1-", "SWMKEY-1-"),

	// --- Work tools ---
	prefixed("notion_token", "Notion token", `ntn_[0-9]{11}[A-Za-z0-9]{35}`, "ntn_{d:11}{an:35}", betterleaks, "ntn_"),
	prefixed("linear_key", "Linear key", `lin_(?:api|oauth)_[A-Za-z0-9]{40,}`, "lin_api_{an:40}", betterleaks, "lin_api_", "lin_oauth_"),
	prefixed("figma_token", "Figma token", `figd_[A-Za-z0-9_-]{38,}`, "figd_{url:40}", betterleaks, "figd_"),
	// Early on, one character outside ACGTN tells a token from a line of DNA.
	with(prefixed("atlassian_token", "Atlassian token", `ATCTT3[A-Za-z0-9_=-]{99,}|ATAT[ACGTN]{0,10}[BD-FH-MO-SU-Za-z0-9_=-][A-Za-z0-9_=-]{98,}`, "ATATT3xFfGF0{url:170}", "https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/, https://github.com/secretlint/secretlint/blob/master/docs/rules/atlassian.md", "ATAT", "ATCTT3"),
		func(r *Rule) {
			r.Verified = "2026-12-31"
			r.Examples = append(r.Examples, "using <<ATCTT3xFfGN0{url:170}={HEX:8}>> now")
			r.NonExamples = append(r.NonExamples, "ATCTT3xFfGN0", "GATCTT3{AN:100}", "ATCTT---{AN:120}")
		}),
	with(prefixed("airtable_token", "Airtable token", `pat[A-Za-z0-9]{14}\.[a-f0-9]{64}`, "pat{an:14}.{hex:64}", "https://airtable.com/developers/web/guides/personal-access-tokens", "pat"), func(r *Rule) {}),

	// --- Generic formats ---
	{
		ID: "jwt", Name: "JSON Web Token", Keywords: []string{"eyJ"},
		Regex: re(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`),
		Examples: []string{
			"<<eyJ{url:33}.eyJ{url:60}.{url:43}>>", "token=<<eyJ{url:33}.eyJ{url:60}.{url:342}>>", "Bearer <<eyJ{url:33}.eyJ{url:60}.{url:43}>>",
			`"id_token":"<<eyJ{url:33}.eyJ{url:60}.{url:43}>>"`, "?jwt=<<eyJ{url:33}.eyJ{url:60}.{url:43}>>&x=1",
		},
		NonExamples: []string{"eyJ", "eyJhbGciOiJ", "eyJ.eyJ.x", "eyJ{an:20}", "eyJ{an:20}.abc.def"},
		Source:      "https://www.rfc-editor.org/rfc/rfc7519", Verified: checked,
	},
	{
		ID: "encoded_private_key", Name: "Base64-encoded private key", Keywords: []string{"LS0tLS1CRUdJTi"}, Find: FindEncodedPrivateKey,
		Examples: []string{
			"  tls.key: <<LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo{an:400}>>", "key=<<LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk{an:400}>>",
			`"k":"<<LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K{an:400}>>"`, "<<LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0t{an:200}==>>",
			"client-key-data: <<LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk{an:40}>>",
		},
		NonExamples: []string{
			"  tls.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk{an:400}", "LS0tLS1CRUdJTi", "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0K{an:40}", "LS0tCg==", "LS0tLS1CRUdJTiBD",
		},
		Source: "https://kubernetes.io/docs/concepts/configuration/secret/", Verified: checked,
	},
	{
		ID: "docker_auth", Name: "Docker registry login", Keywords: []string{`"auth`}, Find: findDockerAuth, MidWord: true, Context: true,
		Examples: []string{
			`"auth": "<<am86aHVudGVyMnB3OTk=>>"`, `{"auths":{"r.io":{"auth":"<<am86aHVudGVyMnB3OTk=>>"}}}`, `	"auth": "<<dTpw{b64:20}>>"`, `{\"auth\":\"<<dTpw{b64:20}>>\"}`, `"auth" : "<<dTpw{b64:40}>>",`,
		},
		NonExamples: []string{`"auth": "bearer"`, `"auth": "enabled1"`, `"auth": true`, `"auth": "{hex:7}"`, `"authority": "am86aHVudGVyMnB3OTk="`},
		Source:      "https://docs.docker.com/reference/cli/docker/login/", Verified: checked,
	},
	prefixed("encoded_docker_config", "Base64-encoded Docker config", `eyJhdXRocyI6[A-Za-z0-9+/=]{16,}`, "eyJhdXRocyI6{an:80}", "https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/", "eyJhdXRocyI6"),
	{
		ID: "db_url_password", Name: "Password in a URL", Keywords: []string{"://"}, Find: findURLPassword, MidWord: true,
		Examples: []string{
			"DATABASE_URL=postgres://app:<<{an:24}>>@db:5432/x", "redis://:<<{an:24}>>@cache:6379/0", "postgres://app:<<pa/{an:12}>>@db:5432/x",
			"postgres://app:<<Xy@{an:12}>>@db:5432/x", `url = "mongodb+srv://u:<<{an:10}>>@c.example.net/?retryWrites=true"`, "https://user:<<{an:10}>>@example.com/a@b", "amqp://u:<<p?{an:9}#1>>@mq", "git clone https://<<{hex:39}7>>@github.com/o/r",
		},
		NonExamples: []string{
			"http://localhost:4873/@types/node", "https://example.com/a:b@c", "http://127.0.0.1:8080", "postgres://app:${DB_PASS}@db/x", "ssh://git@github.com:22/x",
			"http://[::1]:80/@x", "docker://alpine:3.20@sha256:{hex:64}", "https://user:<password>@host/", "https://medium.com/@user",
		},
		Source: "https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1", Verified: checked,
	},
	{
		ID: "auth_header", Name: "Authorization header", Context: true, Keywords: []string{"authorization", "bearer"},
		Find: findAuthorization, SpaceSep: true, MidWord: true,
		Examples: []string{
			"Authorization: Bearer <<{an:39}7>>", "> authorization: Basic <<{an:23}7>>", `"Authorization": "token <<{an:39}7>>"`,
			"Proxy-Authorization: Basic <<{an:23}7==>>", "sending Bearer <<{an:39}7>>", "Authorization: <<{an:39}7>>",
			"> Authorization: Basic <<dXNlcjpwYXNz>>", "map[Authorization:[Basic <<{an:23}7>>]]", "Authorization: Bearer <<{al:35}A>>",
		},
		NonExamples: []string{
			"Authorization: Bearer <token>", "Authorization: Bearer $TOKEN", "Authorization required", "bearer authentication", "authorization: token expired", "authorization token missing", "authorization: authenticated", "- Bearer https://tools.ietf.org/html/rfc6750",
		},
		Source: "https://www.rfc-editor.org/rfc/rfc9110#name-authorization", Verified: checked,
	},
	{
		ID: "cookie_header", Name: "Cookie header", Context: true, Keywords: []string{"cookie"},
		Regex: re(`(?i)cookie(?:["']?:|["']\s*=>)\s*["']?([^\s=;,"'(){}]+=[^\r\n"']{8,})`), Group: 1,
		Examples: []string{
			"Cookie: <<sid={an:32}; theme=dark>>", "< set-cookie: <<session={an:32}; Path=/; HttpOnly>>", "curl -H 'Cookie: <<a={an:20}>>'", "Set-Cookie: <<id={an:20}>>", "> Cookie: <<_gitlab_session={hex:32}>>",
			"  cookie: '<<sid={an:20}; theme=dark>>',", `"cookie": "<<sid={an:20}>>"`,
		},
		NonExamples: []string{"Cookie: none", "cookie: true", "Set-Cookie:", "the cookie: a story", "cookie: a=b"},
		Source:      "https://www.rfc-editor.org/rfc/rfc6265", Verified: checked,
	},
	{
		ID: "curl_user", Name: "curl -u password", Context: true, Keywords: []string{"curl"},
		Regex: re(`curl\s(?:[^|]*?\s)?(?:-[a-zA-Z]{0,6}u\s*|--user[ =]\s*)["']?[^\s:"'$]+:([^\s"'$]{4,})`), Group: 1, SpaceSep: true,
		Examples: []string{
			"curl -u admin:<<{an:12}>> https://x", "+ curl --user 'admin:<<{an:12}>>' https://x", "curl -s -uadmin:<<{an:12}>> x", `curl -u "a:<<{an:12}>>" x`, "curl --user=a:<<{an:9}>> x", "curl -su admin:<<{an:9}>> https://x",
		},
		NonExamples: []string{"curl -u admin https://x", "curl -u admin:$PASS https://x", "curl https://x", "-u admin:{an:12}", "curl -u $USER:$PASS x"},
		Source:      "https://curl.se/docs/manpage.html#-u", Verified: checked,
	},
	{
		ID: "sql_password", Name: "Password in an SQL statement", MidWord: true,
		Keywords: []string{"password", "identified"}, Find: findSQLPassword, Hold: holdSQLPassword,
		Examples: []string{
			"ALTER USER app WITH PASSWORD '<<{an:16}>>';", "CREATE ROLE app LOGIN PASSWORD '<<{an:7} {an:6}>>' VALID UNTIL 'infinity';", "alter role app password '<<{an:4}''{an:12}>>'",
			"LOG:  statement: CREATE ROLE app NOSUPERUSER ENCRYPTED PASSWORD '<<SCRAM-SHA-256$4096:{b64:22}==${b64:43}=:{b64:43}=>>';",
			"CREATE USER 'app'@'%' IDENTIFIED BY '<<{an:16}>>';", "ALTER USER 'app'@'%' IDENTIFIED WITH caching_sha2_password BY '<<{an:16}>>'", `near 'IDENTIFIED BY "<<{an:16}>>"' at line 1`,
			"GRANT ALL ON *.* TO 'app'@'%' IDENTIFIED BY PASSWORD '<<*{HEX:40}>>' WITH GRANT OPTION", "SET PASSWORD FOR 'app'@'%' = '<<{an:16}>>';", "SET PASSWORD FOR 'app'@'%' = PASSWORD('<<{an:16}>>');",
			"CREATE USER app IDENTIFIED BY <<{an:16}>>;", `{"sql":"CREATE USER app IDENTIFIED BY \"<<{an:16}>>\""}`, `+ psql -c 'ALTER USER app PASSWORD '\''<<{an:16}>>'\'''`,
			"CREATE USER MAPPING FOR app SERVER s OPTIONS (user 'r', password '<<{an:16}>>');", "  WITH PASSWORD '<<Blue horse {an:7}7>>'",
			`+ psql -c 'ALTER USER app PASSWORD '"'"'<<{an:16}>>'"'"''`,
			`SET PASSWORD FOR app@localhost = '<<{an:16}>>';`,
			`{"sql":"ALTER USER app WITH\nPASSWORD '<<{an:16}>>'"}`,
			`{"sql":"CREATE USER app\nIDENTIFIED BY '<<{an:16}>>'"}`,
			`alter user app identified by '<<correct horse battery staple>>';`,
			`ALTER USER app PASSWORD   '<<{an:16}>>';`,
			`ALTER USER app WITH PASSWORD E'<<{an:16}>>';`,
			`ALTER USER app WITH PASSWORD $$<<{an:16}>>$$;`,
			`CREATE OR REPLACE USER app PASSWORD '<<{an:16}>>'`,
			`ALTER LOGIN sa WITH PASSWORD = '<<{al:16}>>';`,
			`    PASSWORD '<<{an:16}>>'`,
			`{"q":"ALTER USER app PASSWORD \u0027<<{an:16}>>\u0027"}`,
			`CREATE DATABASE LINK l CONNECT TO app IDENTIFIED BY <<{an:16}>> USING 'db';`,
		},
		NonExamples: []string{
			"ALTER USER app WITH PASSWORD NULL;", "ALTER USER app WITH PASSWORD '***';", "ALTER USER app WITH PASSWORD '$APP_PASSWORD';", "CREATE USER app IDENTIFIED BY RANDOM PASSWORD;",
			"CREATE USER app IDENTIFIED EXTERNALLY;", "the resource identified by 'my-resource' was not found", "each user is identified by a number", "GRANT SELECT ON password TO 'app';", "invalid password 'must not be empty'",
			`{"sql":"create user app","password":""}`, "Create user jo with password? [y/N]", "change your password\f", "identified\fby PASSWORD\f",
			"PASSWORD = 'user_password'", "PASSWORD = '/run/secrets/pw'", "Login with password 'disabled' in config", "Could not create user bob: password 'is too short (minimum is 8)'",
			"Added: grant users password 'reset' flow", `"CREATE USER " + user + " IDENTIFIED BY " + pw`, "ALTER USER app PASSWORD ':pw'", "ALTER USER app PASSWORD '/run/secrets/pw'",
			`Users are identified by name. Continue? [y/N]`, `create user failed: password "must contain at least 8 characters"`, `Failed login password "attempts": 3`, `cannot create user bob: identified by uid 1000 already`, `"CREATE USER " + u + " WITH PASSWORD '" + pw + "'"`, `f"ALTER USER {u} WITH PASSWORD '{pw}'"`, `ALTER USER app PASSWORD '?'`, `CREATE USER app IDENTIFIED WITH auth_socket AS 'app_os_user'`,
			`log in with password "Enter your password"`,
		},
		Source: "https://www.postgresql.org/docs/current/sql-createrole.html, https://dev.mysql.com/doc/refman/8.4/en/create-user.html", Verified: "2026-12-28",
	},
	{
		ID: "xml_secret", Name: "Password, secret, token or key in an XML or HTML tag", MidWord: true,
		Keywords: []string{"pass", "pwd", "secret", "token", "key", "credential"}, Find: findXMLSecret, Hold: holdXMLSecret,
		Examples: []string{
			`<add key="Password" value="<<{an:15}7>>"/>`, `<add key="Password" value="<<changeme>>"/>`, `<entry key="db.password"><<letmein>></entry>`, `<input type="password" name="p" value="<<kingfisher>>">`,
			`    <property name="password" value="<<{an:15}7>>" />`,
			`<property name="hibernate.connection.password"><<{an:15}7>></property>`,
			`<entry key="db.password"><<{an:15}7>></entry>`,
			`<param name="api_key"><<{an:31}7>></param>`,
			`<meta-data android:name="com.example.API_KEY" android:value="<<{an:31}7>>"/>`,
			`<property name="password" value="<<{an:8}&#034;{an:7}7>>"/>`,
			`<button type="submit" name="reset_token" value="<<{an:15}7>>">`,
			`<input type="password" name="p" value="<<{an:15}7>>">`,
			`<input type=password name=p value=<<{an:15}7>>>`,
			`<option name='DB_PASS' value='<<{an:14}7!>>'/>`,
			`{"config":"<add key=\"ClientSecret\" value=\"<<{an:31}7>>\"/>"}`,
			`<property name="password"><![CDATA[<<{an:8}<{an:8}7>>]]></property>`,
			`<add key="LogLevel" value="debug"/><add key="Password" value="<<{an:4} {an:8}7>>"/>`,
			`<beans:property name = "password" value = "<<{an:15}7>>"/>`,
			`<entry key="password"><<{an:15}7>>`,
			`<entry key="password"> <<{an:15}7>> </entry>`,
			`<property name="password" value="<<{cipher}{hex:31}7>>"/>`,
			`<parameter name="password" encrypted="false" value="<<{an:4}>{an:11}7>>">`,
		},
		NonExamples: []string{
			`<add key="Password" value=""/>`, `<add key="Password" value="********"/>`, `<property name="password" value="${db.password}"/>`,
			`<property name="password" value="#{systemProperties['db.password']}"/>`, `<property name="password">@db.password@</property>`,
			`<string name="password">Password</string>`, `<string name="password">パスワード</string>`, `<string name="password">Contraseña</string>`,
			`<string name="password_hint">Use 8 characters or more</string>`, `<string name="new_password">At least 8 characters</string>`,
			`<item name="password">@string/password_v2</item>`, `<color name="token">#FF00AA11</color>`,
			`<input type="password" name="password" placeholder="Password123">`, `<input type="password" name="password" value="<?= $password1 ?>">`,
			`<option name="user" value="{an:16}"/>`, `<key name="a" value="{an:16}"/>`, `<property name="maxTokens" value="4096"/>`,
			`<entry key="password"><value>{an:16}</value></entry>`, `if a <b name="password" {an:16}`, `<property name="password"/>{an:16}</property>`,
			`<Input type="password" value={confirmPassword2} />`, `<Field name="password" value={t('login.password2', "x")} />`, `<li key="password">{t('login.password2')}</li>`,
			`<input type="password" value="[[${user.password2}]]">`, `<property name="password" value="__DB_PASSWORD_1__"/>`,
			`<string name="password">"Passwort"</string>`, `<string name="password">Password:%s</string>`, `<string name="wifi_password">WPA/WPA2-PSK</string>`, `<li key="token">refresh_token_v2</li>`,
			`<Input type="password" onChange={e=>handleChange('password',e.target.value)}/>`, `<Input name="password" validate={v=>v.length>=8}/>`, `<input type="password" name="p">(min.8)</label>`,
			`<testcase name="test_password">AssertionError:expected'a'</testcase>`, `<entry key="password">8文字以上</entry>`, `<property name="password">&db_password1;</property>`,
			`<string name="password">パスワード(8文字以上)</string>`, `<string name="password">비밀번호(8자이상)</string>`, `<string name="forgot_password">Forgot&#160;password?</string>`, `<string name="error_password">%1$s:%2$d</string>`,
			`<input type="submit" name="reset_password" value="Reset password #1">`, `<input name="show_password" type="checkbox" value="option_1">`,
			`<property name="tokenFactory" value="com.example.TokenFactory2"/>`, `<property name="token" value="4096"/>`,
			`<property name="password" value="required"/>`, `<property name="passphrase" value="kingfisher"/>`, `<label name="password">Kennwort</label>`,
			`<input name="reset_password" value="Continue #1" type="submit">`, `<input type="image" name="forgot_password" value="Continue">`,
		},
		Source: "https://learn.microsoft.com/dotnet/framework/configure-apps/file-schema/appsettings/, https://docs.spring.io/spring-framework/reference/core/beans/dependencies/factory-properties-detailed.html", Verified: "2026-12-28",
	},
	{
		ID: "discord_token", Name: "Discord bot token", Keywords: []string{"."}, Find: findDiscordToken, Hold: holdAt(discordOpen),
		Examples: []string{
			"DISCORD=<<MTIzNDU2Nzg5MDEyMzQ1Njc4.{url:6}.{url:38}>>", `client.run("<<MTIzNDU2Nzg5MDEyMzQ1Njc4.{url:6}.{url:38}>>")`, "logging in with <<OTg3NjU0MzIxMDk4NzY1NDMyMQ.{url:6}.{url:38}>>",
			"Authorization: Bot <<NDU2Nzg5MDEyMzQ1Njc4OTA.{url:6}.{url:27}>>", `log\n<<MTIzNDU2Nzg5MDEyMzQ1Njc4.{url:6}.{url:38}>>\nnext`,
		},
		NonExamples: []string{
			"MTIzNDU2Nzg5MDEyMzQ1Njc4", "MTIzNDU2Nzg5MDEyMzQ1Njc4.{url:6}", "Module{an:18}.{url:6}.{url:38}", "MTIzNDU2Nzg5MDEyMzQ1Njc4.{url:6}.short", "eyJ{an:21}.{url:6}.{url:38}", "node_modules/a.config.js", "1.234567.89",
		},
		Source: "https://discord.com/developers/docs/reference#authentication", Verified: "2026-12-29",
	},
	{
		ID: "japanese_password", Name: "Password with a Japanese label", MidWord: true, Keywords: []string{"パスワード", "パスフレーズ", "暗証番号", "：", "＝"},
		Find: findJapanesePassword, Hold: holdJapanese,
		Examples: []string{
			"初期パスワード：<<{an:11}7>>", "パスワード: <<{an:11}7>>", "仮パスワードは「<<{an:11}7>>」です", "パスワード（初回のみ）：<<{an:11}7>>", `"パスワード":"<<{an:11}7>>"`, "暗証番号：<<{d:4}>>", "パスワード：<<{an:7}7{an:4}>>を入力してください", "初期パスワード：<<kingfisher>>", "初期パスワード：　<<{an:11}7>>", "password： <<{an:11}7>>",
		},
		NonExamples: []string{
			"パスワード: 8文字以上で入力してください", "パスワード：", "パスワード：********", "パスワードは必須です", "パスワード：<password>", "暗証番号は4桁です", "パスワード: 12345678文字", "パスワード：英数字8文字", "パスワード: invalid", "パスワードは1Passwordで管理", "パスワードはSHA256でハッシュ化されます", "パスワード: OAuth2を使用", "注意：kingfisher7", "パスワード：https://example.com/reset2",
		},
		Source: "docs/specs/002-pattern-library.md", Verified: "2026-12-29",
	},
	{
		ID: "command_password", Name: "Password in a short option of mysql, sshpass or ssh-keygen", MidWord: true, Keywords: []string{"mysql", "mariadb", "sshpass", "ssh-keygen"},
		Find: findCommandPassword, Hold: holdCommand,
		Examples: []string{
			"mysql -uroot -p<<{an:12}>> db", "+ mysqldump -h db -u root -p'<<{an:5} {an:6}>>' app", `docker exec db mysql -uroot -p"<<{an:12}>>" -e 'select 1'`, "/usr/bin/mysqladmin -p<<{al:12}>> ping", "sshpass -p <<{an:12}>> ssh -p 22 jo@host",
			"sshpass -p'<<{an:12}>>' scp a b", `ssh-keygen -t ed25519 -N "<<{an:4} {an:7}>>" -f key`, "mariadb -p<<{an:12}>>",
			`test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-u", "root", "-p<<{an:12}>>"]`, `mysql -e "select 1;" -uroot -p<<{an:12}>>`,
		},
		NonExamples: []string{
			"mysql -u root -p", "mysql -u root -p app", "mysql -P3306 -h db", "mysql -p$PASS db", `mysql -p"$MYSQL_PASSWORD" db`, "mysql -p${PASS}", "docker run --name mysql -p3306:3306 mysql:8", "docker run --name mysql -p 3306:3306 mysql:8",
			`ssh-keygen -t ed25519 -N "" -f key`, "ssh-keygen -N '' -f key", "sshpass -e ssh host", "mysql -p<password>", "mysql is up; mkdir -parents", "the mysql client",
			"find /var/lib/mysql -type f -print", "rsync -a /var/lib/mysql -progress", "docker run -d --name mysql -p3306 mysql", "docker run --name mysql -p3306-3310:3306-3310 x",
		},
		Source: "https://dev.mysql.com/doc/refman/8.4/en/password-security-user.html", Verified: "2026-12-29",
	},
	{
		ID: "spaced_secret", Name: "Password after its name and a blank", MidWord: true, Keywords: []string{"pass", "masterauth", "pwd", "secret", "token", "key", "credential", "securestring"},
		Find: findSpaced, Hold: holdSpaced,
		Examples: []string{
			"requirepass <<{an:12}>>", "masterauth <<{an:12}>>", `CONFIG SET requirepass "<<{an:12}>>"`, "redis-server --requirepass <<{an:12}>> --port 6379", "requirepass <<kingfisher>>",
			"DB_PASSWORD\t<<{an:11}7>>", "user\tjo\tpassword\t<<{an:11}7>>\tport\t1", "api_key\t<<{an:31}7>>", "password\t<<kingfisher>>",
			"The password is <<{an:11}7>>", "Your new password is: <<{an:11}7>>.", "password was set to '<<{an:11}7>>'", "password    <<aB3c{an:8}>>", "  api_key      <<aB3c{an:28}>>", " password | <<aB3c{an:8}>>", "PARAMETER\tarn:aws:ssm:us-east-1:123456789012:parameter/x\ttext\t/x\tSecureString\t<<{an:12}>>\t1", "db_password   | <<aB3c{an:16}>>", "token    <<{hex:40}>>", "secret_key    <<{al:4}/aB3{an:32}Gz1x>>", "[Note] A temporary password is generated for root@localhost: <<{an:4}!{an:7}>>",
		},
		NonExamples: []string{
			"requirepass", "# requirepass foobared", "the requirepass option is set", "requirepass is not set", "requirepass $REDIS_PASS", "ok  \texample.com/app/password\t0.412s", "DB_PASSWORD\t2026-12-26T10:00:00Z", "password\t24 bytes", "token\t1024", "id\tpassword\temail",
			"user\tpassword\temail\tcreated", "password\tstring", "The password is required", "the password is 8 characters", "password is base64-encoded", "password is SHA256", "password is case-sensitive now", "the password is incorrect", "key\tvalue12345", "password is 12-character", "parse_token\tsrc/lexer2.go\t1", "Secret\tdefault/db-creds-7f9c6\tsynced", "the password is 2FA-protected",
			"password    required", "Password    [32]byte", "rotate-token    ip-10-0-1-23.ec2.internal", "sync-secret    gke-prod-pool-1-7f9c6d5b-x2kq", "db-password    sha256:9f8a7b6c5d4e", "user-password    Terminated:137", "reset-password    v1.24.0-rc1", "password     required,min=8", "Token    JWT-RS256", "secret-key    RSA2048withSHA256", "private-key    ./keys/Prod1Key.pem", "\tPassword    *uint16", "Token  [32]byte", "Password  uint64", "password    kingfisher", "token  text", "  --password    string2", " password | character varying(255)", "id | password", "password | email", "token        2h45m", "secret  default/db-creds-7f9c6", "password_hash | {an:20}7", "password    8 characters", "- password    {an:11}7 x",
		},
		Source: "https://redis.io/docs/latest/operate/oss_and_stack/management/security/", Verified: "2026-12-29",
	},
	{
		ID: "laravel_key", Name: "Laravel application key", MidWord: true, Keywords: []string{"base64:"}, Hold: holdAt(laravelOpen),
		Regex: re(laravelLabel + `(base64:(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==))`), Group: 1,
		Examples: []string{
			"APP_KEY=<<base64:{b64:43}=>>", "APP_KEY: <<base64:{b64:43}=>>", `"app.key": "<<base64:{b64:43}=>>"`, "'key' => '<<base64:{b64:43}=>>',", "APP_KEY=<<base64:{b64:22}==>>",
		},
		NonExamples: []string{"APP_KEY=", "APP_KEY=base64:", "APP_KEY=base64:short=", "sha256-base64:{b64:43}=", "key: base64:{b64:10}", "data:image/png;base64:{b64:43}="},
		Source:      "https://laravel.com/docs/12.x/encryption", Verified: "2026-12-29",
	},
	{
		ID: "pgpass_password", Name: "Password in PostgreSQL's .pgpass", MidWord: true, Keywords: []string{":*:", ":5432:", ":5433:", ":6432:"}, Find: findPgpass, Hold: holdPgpass,
		Examples: []string{
			"db.example.com:5432:app:jo:<<{an:12}>>", "*:*:*:jo:<<{an:12}>>", "localhost:5432:*:postgres:<<kingfisher>>", "10.0.0.1:6432:app:jo:<<{an:6}\\:{an:5}>>", "db:5433:app:jo:<<{an:12}>>",
		},
		NonExamples: []string{"db:5432:app:jo:", "db:5432:app:jo:***", "main.go:12:5:error:unused", "0.0.0.0:5432->5432/tcp, :::5432->5432/tcp", "hostname:port:database:username:password", "tcp:5432:open", "at db:5432:app:jo:{an:12} there", "daemon:*:19000:0:99999:7:::", "arn:*:lambda:*:*:function:foo", "app.log:5432:10:20:30"},
		Source:      "https://www.postgresql.org/docs/current/libpq-pgpass.html", Verified: "2026-12-29",
	},
	{
		ID: "jwk_private_key", Name: "Private part of a JSON Web Key", Context: true, MidWord: true,
		Keywords: []string{`"d"`, `"d\"`, `"p"`, `"p\"`, `"q"`, `"q\"`, `"dp"`, `"dp\"`, `"dq"`, `"dq\"`, `"qi"`, `"qi\"`, `"k"`, `"k\"`}, Find: findJWK,
		Examples: []string{
			`{"kty":"EC","crv":"P-256","d":"<<{url:40}aB3>>"}`, `  "d": "<<{url:40}aB3>>",`, `  "dp": "<<{url:90}aB3>>",`, `{"kty":"oct","k":"<<{url:40}aB3>>"}`, `{\"kty\":\"OKP\",\"d\":\"<<{url:40}aB3>>\"}`, `  "qi": "<<{url:90}aB3>>"`,
		},
		NonExamples: []string{`{"d":"M10 10L20 20"}`, `{"d":"{hex:64}"}`, `{"kty":"EC","x":"{url:43}","y":"{url:43}"}`, `{"k":"{an:43}"}`, `{"p":"{an:43}"}`, `"d": 5`, `{"kid":"{url:43}"}`},
		Source:      "https://www.rfc-editor.org/rfc/rfc7518#section-6", Verified: "2026-12-29",
	},
	{
		ID: NamedSecretID, Name: "Value labelled as a password, secret, token or key", Context: true,
		Keywords: []string{"pass", "pwd", "secret", "token", "key", "credential", "x-amz-signature", "cookie", "authorization", `"sensitive`, "securestring", "vault.azure.net/secrets/", "auth_salt", "logged_in_salt", "nonce_salt"}, Find: findNamed, MidWord: true,
		Examples: []string{
			"DB_PASSWORD=<<{an:20}>>", "      POSTGRES_PASSWORD: <<{an:19}7>>", `  password: <<{an:31}7>>`, `"api_key": "<<{an:31}7>>"`, `REDIS_PASSWORD="<<{an:3}7 {an:9}>>"`,
			`"Env": ["POSTGRES_PASSWORD=<<{an:12}>>", "PATH=/bin"]`, "mysqldump --password=<<{an:11}7>> db", "tool --api-token <<{an:19}7>> run", "Server=x;Password=<<{an:11}7>>;Database=y",
			"https://x.test/cb?access_token=<<{an:19}7>>&state=1", `{\"client_secret\":\"<<{an:19}7>>\"}`, "SECRET_KEY_BASE_TOKEN=<<{hex:64}>>", "PrivateKey = <<{an:42}7=>>", "x-api-key: <<{an:19}7>>",
			"MYSQL_ROOT_PASSWORD: <<kJ8(vT2{an:3}>>", "spring.datasource.password=<<kJ8|vT2{an:3}>>", "password: <<kJ8;vT2{an:3}>>", "password: <<kJ8vT2'{an:3}>>", "password: <<kJ8<vT>2{an:3}>>", "password: [<<kJ8vT2{an:3}>>", `"password": "<<<kJ8vT2{an:3}>>"`,
			"api_token: <<kJ8!vT2$q?9zLm{an:3}>>", "machine h.example.com login jo password <<{an:10}>>", "password=<<{an:9}7>>; path=/",
			"DB_PASS=<<{an:14}>>", "Server=db;Uid=sa;Pwd=<<{an:13}7>>;", "APP_SECRETS=<<{an:20}>>", "JWT_SECRET_VALUE=<<{an:20}>>", "API_KEY_V2=<<{an:20}>>",
			"password: <<correcthorsebattery>>", `{"password":"<<S3cr3t P@ss w0rd>>"}`, "spring.datasource.password=<<Abc$def{d:2}>>", "password: <<48{d:4}>>", "  password: <<aHVudGVy>>",
			"DB_PASSWORD=<<(aB3{an:6})>>", "DB_PASSWORD=<</aB3/{an:5}>>", "DB_PASSWORD=<<correct horse battery staple>>", "password=<<abcDEF12&ghi{an:5}>>", "<password><<{an:11}7>></password>",
			`["--password","<<{an:11}7>>"]`, `{"name":"DB_PASSWORD","value":"<<{an:14}>>"}`, "map[X-Api-Key:[<<{an:19}7>>]]", "DB_PASSWORD=<<{an:14}>> ./run.sh now",
			"  tls.key: <<TUlJ{an:36}7>>", `{"db":{"sensitive":true,"type":"string","value":"<<{an:12}>>"}}`, "redis-server --requirepass=<<{an:12}7>>",
			`    "SecretString": "<<{an:31}7>>",`, "SecretString: <<{an:15}7>>", "SecretString: <<{an:7} {an:7}, {an:6}>>", `{"Name":"/prod/db","Type":"SecureString","Value":"<<{an:12}>>","Version":1}`,
			`{"Name":"/prod/db","Type":"SecureString","KeyId":"alias/aws/ssm","LastModifiedDate":1582154711.976,"LastModifiedUser":"arn:aws:iam::123456789012:user/jo","Value":"<<{an:12}>>","Version":1}`,
			`{"id":"https://v.vault.azure.net/secrets/ab/{hex:32}","name":"ab","tags":null,"value":"<<{an:12}>>"}`,
			"password: <<abcdefghij>>", "password=<<changeme>>", "password = <<Sunshine>>", `"password": "<<letmein>>",`, "  passwd: <<admin>> # for tests", "Driver={x};Uid=sa;Pwd=<<kingfisher>>;", "Driver={x};UID=sa;PWD=<<{an:12}>>;Encrypt=yes", "Server=db;UID=sa;PWD=<<kingfisher>>;Encrypt=yes", "tool --password <<kingfisher>> run",
			"password: <<correct-horse-battery-staple>>", "user=jo password=<<kingfisher>> host=db", "{user: jo, password: <<kingfisher>>, port: 1}", "new_password: <<kingfisher!>>",
			"API Key: <<{an:31}7>>", "Your new API key: <<{hex:31}7>>", "Access key = <<{an:31}7>>", `"API Key": "<<{an:31}7>>",`, "| API Key | <<{an:31}7>> |", "Private Key: <<{an:42}7=>>",
			`{"msg":"done\nAPI Key: <<{hex:31}7>>\n"}`, `b'GET / HTTP/1.1\r\nX-Api-Key: <<{hex:31}7>>\r\n\r\n'`, "Unseal Key 1: <<{al:20}{an:22}7=>>", "Recovery Key 12: <<{al:20}{an:22}7=>>", "Unseal Key: <<{al:20}{an:22}7=>>", "| Unseal Key 1 | <<{al:20}{an:22}7=>> |", `"Unseal Key 1": "<<{al:20}{an:22}7=>>"`, "Unseal Key 1 = <<{al:20}{an:22}7=>>", "Unseal Key 1=<<{al:20}{an:22}7=>>", "[Unseal Key 1]: <<{al:20}{an:22}7=>>", "`Unseal Key 1`: <<{al:20}{an:22}7=>>",
			"kubeadm join 10.0.0.1:6443 --token <<k{lan:5}.q{lan:14}7>> \\", "- token: <<k{lan:5}.q{lan:14}7>>", "token: <<k{lan:4}7.abcdefghijklmnop>>", "[bootstrap-token] Using token: <<k{lan:5}.q{lan:14}7>>", `"token": "<<k{lan:5}.q{lan:14}7>>"`,
			`{:host "db", :password "<<{an:11}7>>"}`, `{:db/password   "<<{an:11}7>>", :x 1}`, `::api-key "<<{hex:31}7>>"`, `"{:password \"<<{an:11}7>>\"}"`, `(connect :user "jo" :password "<<kingfisher>>")`,
			"define('DB_PASSWORD', '<<{an:11}7>>');", "define( 'AUTH_KEY',         '<<{an:9} |{an:20}\"<{an:12} {an:18}>>' );", `{:m "see :foo " :x {:password "<<{an:11}7>>"}}`, "define('NONCE_KEY', '<<${{an:20}#{an:40}>>');", "define('NONCE_SALT',       '<<{an:9} |{an:20}>#{an:12} {an:18}>>');", `define("API_KEY", "<<{hex:31}7>>");`, "define('DB_PASSWORD', '<<kingfisher>>');", `"wp-config.php": "<?php\ndefine('DB_PASSWORD', '<<{an:11}7>>');\n"`, `{"c":"define(\"DB_PASSWORD\", \"<<{an:11}7>>\");"}`, `define('DB_PASSWORD', '<<{an:11}7>>`,
		},
		NonExamples: []string{
			"password = password", "token = getToken()", "token: Token", "PASSWORD=$PASSWORD", "PASSWORD=${DB_PASSWORD:-}", "PASSWORD=", "password: <your password>", `password: "********"`,
			"PWD=/home/user/project", "OLDPWD=/home/user/project", "DB_PASSWORD_FILE=/run/secrets/db", "DB_PASSWORD=/run/secrets/db", `"token": "string"`, "max_tokens: 4096", "next_token: {an:30}7",
			"secret = os.environ['SECRET']", `"password": "Enter your password"`, "SyntaxError: unexpected token: foo1234567", "std::token::value1234", "if (password == hunter2x) {", "token: response.data.token",
			"class TokenFactory: SomeFactoryClass", "api_key: str", "key: value12345", "private_key: Ed25519PrivateKey", "this.secret=this.key=K1234", "TIOC_TOKEN = 0x3f879678", "existingSecret: my-db-creds-v2", "secret: my-app-tls-2024", "invalid credentials: user42@example.com",
			`{"name":"LOG_LEVEL","value":"debug123456"}`, "cat password | base64", "compass: north123456", "[sudo] password for jo:", "MAX_TOKENS=4096",
			`"ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCd1f"`, "password: string | null;", "password: Optional[str]", "password: String(255),", "password: getPassword(),", "this.password=null;let z", "password=self.password)",
			"password: { type: String }", "password: z.string().min(8)", "password=args.password2,",
			"--- PASS: TestVet/0 (0.13s)", "    --- PASS: TestAddr/ipv4-in-ipv6 (0.00s)", "this._password=s._password;break", "this.token=null;let z=1", "f.pass = &emptyPass", `token = "X-Fake-Connection-Token"`, "groupname:password:GID:user_list",
			"password: must be longer", "Password: incorrect", "password=invalid", `"password": "required"`, "password: String!", "password: nullable", "Changing password: aborted", "  -p, --password strings   passwords to try", "cd /x;PWD=/x", "password=newValue", "password = user_input", "login(user, password=creds)", "use the --password flag",
			"passwd: files systemd", "input[type=password]:focus", "/etc/passwd:root", `"password": "new-password"`, `"password": "Password"`, "passphrase: kingfisher", "token: kingfisher", "api_key: kingfisher", "password=abc",
			`errorKey: "TokenResponseFactory"`,
			`"SecretString": "string"`, "  SecretString: !Sub my-secret-2", "  SecretString: |-", "SecretString: aws.String(value2)", `{"Name":"/prod/db","Type":"String","Value":"{an:12}"}`, "secret_string = jsonencode(var.db2)", `{"id":"https://v.vault.azure.net/keys/ab/1","value":"{an:12}"}`, "API key: value", "Invalid API key: must be 32 characters", "API Key: <your API key>", "Public Key: {an:31}7", "Primary Key: {an:31}7", "SSH key: {an:31}7", "monkey access point key: {an:31}7", "API Key: https://example.com/keys/v2", "Private key: (hidden)", "Key 1: {an:31}7", "Signing key: SHA256:{an:43}", "Encryption key: arn:aws:kms:us-east-1:123456789012:key/1234", "Signing Key: {HEX:40}", "Access Key: Ctrl+Shift+F12", "Private Key: SHA256:{an:43}", "Private Key: id_ed25519_work2", "Private Key: ECDSA-P256-SHA384", "Secret key: arn:aws:kms:us-east-1:123456789012:key/12345678", "Your API  key: {an:31}7",
			"token: parser.nextidentifierxx", "token = lexer.next_identifier2", "token: abcdef.short7", "token: parsers.nextidentifier12", "token: Parser.nextIdentifier12", "token: config.averylongidentifier7", "key: random.identifierabcde.b7",
			"define( 'DB_PASSWORD', 'password_here' );", "define( 'AUTH_KEY',         'put your unique phrase here' );", "define('TEXT_PASSWORD', 'Passwort');", "define('TEXT_PASSWORD', 'パスワード');", "define('ENTRY_PASSWORD', 'Contraseña:');", "define('ERROR_PASSWORD', 'Your password must have at least 8 characters.');", "define('DB_PASSWORD', getenv('DB_PASSWORD'));", "define('NONCE_KEY', NONCE_VALUE_2);", "define('NONCE_KEY', '${WORDPRESS_NONCE_KEY_OF_PRODUCTION}');", "define('NONCE_KEY', 'Füge hier deine eigene Zeichenkette ein');", "define('SALT', '{an:40}');",
			`{:password "The password of the user"}`, `f.label :password, "Password 12"`, `foo:token "{an:20}7"`, ":token value12345", `std::token "{an:20}7"`,
		},
		Source: "docs/specs/002-pattern-library.md", Verified: checked,
	},
}
