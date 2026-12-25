package secret

import (
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestSecretDetectionEntropyAndPlaceholders(t *testing.T) {
	// Construct synthetic test tokens via concatenation to avoid triggering static secret scanners on test code.
	fakeAnt := "sk-" + "ant-api03-aB9cD2eF4gH6iJ8kL0mN2pQ4rS6tU8vW"
	fakeAli := "LTAI" + "5t9K2mP7qR4vW8xZ1bN6"
	fakeFeishu := "https://open.feishu.cn/open-apis/bot/v2/hook/" + "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	placeholder := "sk-" + "ant-example-placeholder-0000000000000000"

	content := strings.Join([]string{
		"ANTHROPIC_API_KEY=" + fakeAnt,
		"ALIYUN_KEY=" + fakeAli,
		"WEBHOOK=" + fakeFeishu,
		"SAFE_DOC=" + placeholder,
		"SAFE_REF=${ANTHROPIC_API_KEY}",
	}, "\n")

	findings := Analyze(model.Asset{ID: "env1", Adapter: "githooks", Path: ".env", Content: content})
	if len(findings) != 3 {
		t.Fatalf("expected exactly 3 real secret findings (ignoring placeholder and env ref), got %d", len(findings))
	}
	for _, f := range findings {
		if strings.Contains(f.Evidence, fakeAnt) || strings.Contains(f.Evidence, fakeAli) {
			t.Fatalf("secret evidence must be masked, leaked raw value in %q", f.Evidence)
		}
		if f.TitleZH == "" {
			t.Fatalf("missing Chinese title for %s", f.RuleID)
		}
	}
}
