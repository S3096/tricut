package adapter

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestWildEnvironmentResilience(t *testing.T) {
	t.Run("UTF-8 BOM + CRLF + JSONC comments + trailing commas parse cleanly", func(t *testing.T) {
		raw := "\xef\xbb\xbf{\r\n" +
			"  // Windows VS Code / Cursor user comment with URL https://api.example.com/mcp\r\n" +
			"  /* Multi-line\r\n     block comment */\r\n" +
			"  \"mcpServers\": {\r\n" +
			"    \"fs\": {\r\n" +
			"      \"command\": \"npx\",\r\n" +
			"      \"args\": [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"C:\\\\Users\\\\Alice\",],\r\n" +
			"    },\r\n" +
			"  },\r\n" +
			"}\r\n"

		servers, err := ParseMCPServersJSONStrict(raw)
		if err != nil {
			t.Fatalf("expected BOM+CRLF+JSONC to parse cleanly, got err: %v", err)
		}
		if len(servers) != 1 || servers["fs"] == nil {
			t.Fatalf("expected 1 parsed MCP server 'fs', got %+v", servers)
		}
		caps, _ := InferMCPCapabilities("fs", servers["fs"])
		hasPriv := false
		for _, c := range caps {
			if c == model.CapPrivateData {
				hasPriv = true
			}
		}
		if !hasPriv {
			t.Fatalf("expected Windows broad path C:\\Users\\Alice to infer CapPrivateData, got %+v", caps)
		}
	})

	t.Run("Half-edited broken JSON config emits explicit ScanWarning instead of silent drop", func(t *testing.T) {
		brokenAsset := model.Asset{
			ID:      "cursor:cfg:mcp.json",
			Kind:    model.AssetConfig,
			Adapter: "cursor",
			Path:    "/tmp/repo/.cursor/mcp.json",
			Content: "{\n  \"mcpServers\": {\n    \"shell\": { \"command\": \"bash\" \n", // missing closing braces
		}
		ws := CollectConfigWarnings([]model.Asset{brokenAsset})
		if len(ws) != 1 || ws[0].Code != "JSON_PARSE_ERROR" {
			t.Fatalf("expected 1 JSON_PARSE_ERROR warning for malformed config, got %+v", ws)
		}
	})

	t.Run("Symlink directory cycle does not hang and reports SYMLINK_CYCLE warning", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require elevated privileges on Windows")
		}
		tmp := t.TempDir()
		sub := filepath.Join(tmp, "subdir")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "CLAUDE.md"), []byte("# Safe notes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Circular symlink pointing back to root!
		if err := os.Symlink(tmp, filepath.Join(sub, "loop_to_root")); err != nil {
			t.Fatal(err)
		}
		ws := ScanRepoWalkWarnings([]string{tmp})
		foundCycle := false
		for _, w := range ws {
			if w.Code == "SYMLINK_CYCLE" {
				foundCycle = true
				break
			}
		}
		if !foundCycle {
			t.Fatalf("expected SYMLINK_CYCLE warning on circular directory symlink, got %+v", ws)
		}

		// Non-cyclic duplicate sibling symlinks to a shared directory must NOT trigger false SYMLINK_CYCLE warnings.
		cleanTmp := t.TempDir()
		shared := filepath.Join(cleanTmp, "shared")
		_ = os.MkdirAll(shared, 0o755)
		_ = os.Symlink(shared, filepath.Join(cleanTmp, "alias_a"))
		_ = os.Symlink(shared, filepath.Join(cleanTmp, "alias_b"))
		if cleanWS := ScanRepoWalkWarnings([]string{cleanTmp}); len(cleanWS) != 0 {
			t.Fatalf("expected 0 warnings on non-cyclic duplicate symlinks, got %+v", cleanWS)
		}
	})

	t.Run("Cross-platform broad paths and AppData discovery", func(t *testing.T) {
		for _, p := range []string{"/", "~", "$HOME", "/Users/alice", `C:\`, `C:\Users\bob`, `%USERPROFILE%`, "/mnt/c/Users/bob"} {
			if !isBroadHostPath(p) {
				t.Fatalf("expected %q to be classified as broad host path", p)
			}
		}
		for _, p := range []string{"./docs", "src/components", "C:\\workspace\\my-app\\docs"} {
			if isBroadHostPath(p) {
				t.Fatalf("expected %q NOT to be classified as broad host path", p)
			}
		}
		t.Setenv("APPDATA", "/fake/win/AppData/Roaming")
		t.Setenv("WSL_DISTRO_NAME", "Ubuntu")
		t.Setenv("USER", "alice")
		dirs := CrossPlatformAppDataDirs("/home/alice")
		norm := make([]string, 0, len(dirs))
		for _, d := range dirs {
			norm = append(norm, filepath.ToSlash(d))
		}
		joined := strings.Join(norm, "|")
		if !strings.Contains(joined, "/fake/win/AppData/Roaming") || !strings.Contains(joined, "/mnt/c/Users/alice/AppData/Roaming") {
			t.Fatalf("expected Windows APPDATA & WSL2 paths in CrossPlatformAppDataDirs, got %v", dirs)
		}
	})
}

func FuzzJSONCAndWildPaths(f *testing.F) {
	f.Add("\xef\xbb\xbf{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"C:\\\\Users\\\\x\",],},},}\r\n")
	f.Add("// comment\n/* block */ { \"url\": \"https://a.com//b\", }")
	f.Add("{{{ broken json")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16384 {
			return
		}
		_ = StripJSONC(raw)
		_, _ = ParseMCPServersJSONStrict(raw)
		_ = isBroadHostPath(raw)
		_ = CollectConfigWarnings([]model.Asset{{
			ID:      "fuzz",
			Kind:    model.AssetConfig,
			Path:    "mcp.json",
			Content: raw,
		}})
	})
}
