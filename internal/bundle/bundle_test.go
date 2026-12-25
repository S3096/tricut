package bundle

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

func TestCreate_ProducesCompleteVerifiedTarball(t *testing.T) {
	res := model.ScanResult{
		ToolVersion: "5.0.0",
		Targets:     []string{"/workspace/app"},
		Assets:      []model.Asset{{ID: "a1", Name: "mcp.json", RawHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
	}
	res.Finalize()

	outPath := filepath.Join(t.TempDir(), "audit.tar.gz")
	man, err := Create(res, outPath, i18n.LangEN)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if len(man.Files) != 6 {
		t.Fatalf("expected 6 checksummed artifacts in manifest, got %d", len(man.Files))
	}

	f, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[hdr.Name] = true
	}
	for _, want := range []string{
		"tricut-bundle/scan-report.json",
		"tricut-bundle/scan-report.sarif",
		"tricut-bundle/ai-bom.cdx.json",
		"tricut-bundle/executive-brief.md",
		"tricut-bundle/posture.intoto.json",
		"tricut-bundle/dashboard.html",
		"tricut-bundle/manifest.json",
	} {
		if !seen[want] {
			t.Fatalf("missing %s in bundle tar.gz; saw %+v", want, seen)
		}
	}

	// Empty path must error cleanly, and LangZH renders Chinese brief.
	if _, err := Create(res, "   ", i18n.LangEN); err == nil {
		t.Fatalf("expected error on blank output path")
	}
	zhPath := filepath.Join(t.TempDir(), "nested", "audit-zh.tar.gz")
	if manZH, err := Create(res, zhPath, i18n.LangZH); err != nil || len(manZH.Files) != 6 {
		t.Fatalf("expected Chinese nested bundle success, err=%v man=%+v", err, manZH)
	}
}
