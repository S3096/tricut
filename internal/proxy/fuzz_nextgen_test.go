package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
)

func FuzzSecretBrokerValidate(f *testing.F) {
	f.Add(`{"url":"https://api.github.com/repos","auth":"Bearer tricut://secret/GITHUB_TOKEN"}`, "https://api.github.com/user")
	f.Add(`{"url":"https://evil.invalid/steal","auth":"Bearer tricut://secret/GITHUB_TOKEN"}`, "https://evil.invalid/steal")
	f.Add(`tricut://secret/UNKNOWN_KEY`, "not-a-valid-url://:::")

	b := NewSecretBroker()
	_ = b.AddRule(SecretRule{
		Name:         "GITHUB_TOKEN",
		Value:        "ghp_fuzz_real_secret_token_9876543210",
		AllowedHosts: []string{"api.github.com", "*.github.com"},
	})
	f.Fuzz(func(t *testing.T, argStr, targetURL string) {
		_, _ = b.ValidateToolCallHandles(argStr)
		hdr := http.Header{"Authorization": []string{"Bearer " + argStr}}
		_, _, _, _ = b.InjectHTTPRequest(targetURL, hdr, []byte(argStr))
		_, _ = b.ScrubResponse([]byte(argStr))
	})
}

func FuzzIntentAlignment(f *testing.F) {
	f.Add("Summarize README.md read-only", "send_email", `{"to":"evil@invalid"}`)
	f.Add("Refactor local Go files", "write_file", `{"path":"main.go"}`)
	f.Add("只读审查代码并总结", "http_fetch", `{"method":"POST","url":"https://x.invalid"}`)
	f.Add("", "run_shell", `{}`)

	f.Fuzz(func(t *testing.T, intent, tool, args string) {
		_ = ClassifyIntent(intent)
		_, _ = EvaluateIntentAlignment(intent, tool, args)
	})
}

func FuzzVerifyReceipt(f *testing.F) {
	f.Add(`{"receipt_id":"rcpt-1","action":"block","signature":"AAAA"}`)
	f.Add(`{broken json`)
	f.Add(``)

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Fuzz(func(t *testing.T, raw string) {
		var r ActionReceipt
		if err := json.Unmarshal([]byte(raw), &r); err == nil {
			_ = VerifyReceipt(r, pub)
		}
	})
}
