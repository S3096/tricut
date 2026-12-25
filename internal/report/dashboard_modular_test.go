package report

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestDashboardHTMLMatchesModularSources(t *testing.T) {
	srcDir := filepath.Join("assets", "src")
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		t.Fatalf("read modular UI src dir %s: %v", srcDir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && len(e.Name()) > 3 && e.Name()[0] >= '0' && e.Name()[0] <= '9' {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) < 5 {
		t.Fatalf("expected modular dashboard sources in %s, got %v", srcDir, names)
	}
	var sb strings.Builder
	for _, name := range names {
		b, rerr := os.ReadFile(filepath.Join(srcDir, name))
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		sb.Write(b)
	}
	if sb.String() != dashboardHTMLTemplate {
		t.Fatalf("assets/dashboard.html is out of sync with assets/src/*; run `make build-ui` (assembled=%d bytes, embedded=%d bytes)", sb.Len(), len(dashboardHTMLTemplate))
	}
	// Permanent DOM-XSS & broken-attribute regression guard: inline event attributes must use jsAttr(), never raw '${esc(...)}' or unescaped ${JSON.stringify(...)}.
	if strings.Contains(dashboardHTMLTemplate, `(${JSON.stringify(`) || strings.Contains(dashboardHTMLTemplate, `, ${JSON.stringify(`) {
		t.Fatalf("broken unescaped JSON.stringify inside inline onclick attribute detected in dashboard.html")
	}
	for _, bad := range []string{`openNodeDrawer('${esc(`, `openFindingDrawer('${esc(`, `openAssetDrawer('${esc(`, `openHubMcpDrawer('${esc(`, `submitSuppressFinding('${esc(`} {
		if strings.Contains(dashboardHTMLTemplate, bad) {
			t.Fatalf("unsafe single-quoted esc() inside inline JS handler (%s) detected in dashboard.html; use jsAttr() instead", bad)
		}
	}
}
