package bridgeguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func FuzzBridgeGuardAnalyze(f *testing.F) {
	f.Add("src/server.rs", `impl Default for LocalAuthMode { fn default() -> Self { Self::Warn } }`)
	f.Add("src/win.rs", `let s = p.replace('\'', "''"); Command::new("powershell").args(["-Command", &s]);`)
	f.Add("src/bidi.rs", `const CDP_BLOCKED_PROTOCOLS: &[&str] = &["javascript:", "chrome:"];`)
	f.Add("src/bridge.ts", `export async function handleCdpSend(method: string) { return cdp.send(method); }`)

	f.Fuzz(func(t *testing.T, path, content string) {
		a := model.Asset{
			ID:       "fuzz",
			Kind:     model.AssetWorkflow,
			Adapter:  "agentcode",
			Path:     path,
			Content:  content,
			Metadata: map[string]any{"repo_root": "/fuzz"},
		}
		_ = Analyze(a)
	})
}
