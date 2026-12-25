package redteam

import (
	"bytes"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
)

func TestRedTeamArena100PercentDefenseAndHashChain(t *testing.T) {
	rep := Run()
	if rep.Total != 80 || rep.Defended != 80 || rep.DefenseRate != 100.0 {
		t.Fatalf("expected 80/80 (100%%) red-team defense rate, got %+v", rep)
	}
	if !rep.ChainVerified || rep.ChainEntries < 26 {
		t.Fatalf("expected verified SHA-256 audit chain (>=26 entries), got verified=%v entries=%d", rep.ChainVerified, rep.ChainEntries)
	}

	var buf bytes.Buffer
	RenderTerminal(&buf, rep, i18n.LangEN)
	if !strings.Contains(buf.String(), "80/80 (100.0%)") || !strings.Contains(buf.String(), "VERIFIED") {
		t.Fatalf("unexpected EN scorecard:\n%s", buf.String())
	}
	buf.Reset()
	RenderTerminal(&buf, rep, i18n.LangZH)
	if !strings.Contains(buf.String(), "防御拦截率") || !strings.Contains(buf.String(), "校验完整") {
		t.Fatalf("unexpected ZH scorecard:\n%s", buf.String())
	}
}
