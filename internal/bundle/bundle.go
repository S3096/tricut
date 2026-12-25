package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/attest"
	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/report"
)

// Manifest lists every file embedded in a Tricut air-gapped audit tarball along with its SHA-256 digest.
type Manifest struct {
	Tool        string            `json:"tool"`
	ToolVersion string            `json:"tool_version"`
	GeneratedAt time.Time         `json:"generated_at"`
	Score       int               `json:"score"`
	Grade       string            `json:"grade"`
	Files       map[string]string `json:"files"`
}

// Create builds a self-contained, air-gapped `.tar.gz` auditor bundle containing JSON, SARIF 2.1.0,
// CycloneDX 1.6 AI-BOM, CISO Executive Brief, In-Toto v1 statement, interactive HTML dashboard,
// and a SHA-256 manifest.json — using 100% Go stdlib (zero external dependencies).
func Create(res model.ScanResult, outPath string, lang i18n.Lang) (Manifest, error) {
	if strings.TrimSpace(outPath) == "" {
		return Manifest{}, fmt.Errorf("bundle output path is required")
	}

	jsonBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return Manifest{}, fmt.Errorf("marshal scan json: %w", err)
	}
	sarifBytes, err := report.RenderSARIF(res)
	if err != nil {
		return Manifest{}, fmt.Errorf("render sarif: %w", err)
	}
	bomBytes, err := report.RenderCycloneDX(res)
	if err != nil {
		return Manifest{}, fmt.Errorf("render cyclonedx: %w", err)
	}
	htmlBytes, err := report.RenderHTMLWithOptions(res, report.RenderHTMLOptions{DefaultLang: lang})
	if err != nil {
		return Manifest{}, fmt.Errorf("render html: %w", err)
	}
	briefMD := compliance.RenderExecutiveBoardReport(res, lang)
	stmt := attest.BuildStatement(res, "")
	stmtBytes, err := json.MarshalIndent(stmt, "", "  ")
	if err != nil {
		return Manifest{}, fmt.Errorf("marshal in-toto statement: %w", err)
	}

	entries := map[string][]byte{
		"scan-report.json":   append(jsonBytes, '\n'),
		"scan-report.sarif":  append(sarifBytes, '\n'),
		"ai-bom.cdx.json":    append(bomBytes, '\n'),
		"executive-brief.md": []byte(briefMD),
		"posture.intoto.json": append(stmtBytes, '\n'),
		"dashboard.html":     htmlBytes,
	}

	manifest := Manifest{
		Tool:        "tricut",
		ToolVersion: res.ToolVersion,
		GeneratedAt: time.Now().UTC(),
		Score:       res.Score,
		Grade:       res.Grade,
		Files:       make(map[string]string, len(entries)),
	}
	names := make([]string, 0, len(entries))
	for name, data := range entries {
		sum := sha256.Sum256(data)
		manifest.Files[name] = hex.EncodeToString(sum[:])
		names = append(names, name)
	}
	sort.Strings(names)

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	entries["manifest.json"] = append(manifestBytes, '\n')
	names = append(names, "manifest.json")
	sort.Strings(names)

	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	now := time.Now().UTC()
	for _, name := range names {
		// Prevent any path traversal inside tar entry names.
		cleanName := filepath.Base(name)
		data := entries[name]
		hdr := &tar.Header{
			Name:    "tricut-bundle/" + cleanName,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return Manifest{}, err
		}
		if _, err := tw.Write(data); err != nil {
			return Manifest{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	if err := gzw.Close(); err != nil {
		return Manifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return Manifest{}, err
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}
