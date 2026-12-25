package watch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/analyzer/mcpschema"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/proxy"
	"github.com/S3096/tricut/internal/scanner"
)

// Options configures Tricut's continuous MCP Rug-Pull & configuration drift watcher.
type Options struct {
	HostMode      bool
	RepoDirs      []string
	MCPURLs       []string
	ProbeMCP      bool
	Interval      time.Duration
	StateFile     string
	DriftLog      string // Optional append-only JSONL audit trail recording every drift / Rug-Pull event
	WebhookURL    string
	WebhookFormat string
	Once          bool
	FailOnDrift   bool
	Lang          i18n.Lang
	Out           io.Writer
}

// Snapshot captures cryptographic SHA-256 fingerprints of local AI assets and live MCP endpoints.
type Snapshot struct {
	Timestamp     time.Time                    `json:"timestamp"`
	Score         int                          `json:"score"`
	Grade         string                       `json:"grade"`
	AssetHashes   map[string]string            `json:"asset_hashes"`
	FindingKeys   map[string]string            `json:"finding_keys"`
	LiveMCPHashes map[string]LiveMCPEndpointFP `json:"live_mcp_hashes,omitempty"`
}

// LiveMCPEndpointFP pins the bundle hash and individual tool hashes of a live HTTP MCP server.
type LiveMCPEndpointFP struct {
	BundleHash string            `json:"bundle_hash"`
	ToolHashes map[string]string `json:"tool_hashes"`
}

// DriftEvent describes one concrete configuration mutation or post-deployment MCP Rug-Pull.
type DriftEvent struct {
	Kind     string `json:"kind"` // ASSET_ADDED | ASSET_MODIFIED | ASSET_REMOVED | MCP_RUG_PULL | NEW_FINDING
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
	DetailZH string `json:"detail_zh"`
}

// Capture runs a single read-only scan + optional live MCP endpoint probe and builds a Snapshot.
func Capture(ctx context.Context, opts Options) (Snapshot, error) {
	snap := Snapshot{
		Timestamp:     time.Now().UTC(),
		AssetHashes:   map[string]string{},
		FindingKeys:   map[string]string{},
		LiveMCPHashes: map[string]LiveMCPEndpointFP{},
	}

	if opts.HostMode || len(opts.RepoDirs) > 0 {
		res, err := scanner.Run(scanner.Options{
			HostMode: opts.HostMode,
			RepoDirs: opts.RepoDirs,
		})
		if err != nil {
			return snap, err
		}
		snap.Score = res.Score
		snap.Grade = res.Grade
		for _, a := range res.Assets {
			if a.RawHash != "" {
				snap.AssetHashes[a.ID+"|"+a.Path] = a.RawHash
			}
			// Auto-collect discovered HTTP MCP endpoints when --probe is enabled.
			if opts.ProbeMCP && a.Metadata != nil {
				if u, ok := a.Metadata["url"].(string); ok {
					u = strings.TrimSpace(u)
					if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
						if !containsStr(opts.MCPURLs, u) {
							opts.MCPURLs = append(opts.MCPURLs, u)
						}
					}
				}
			}
		}
		for _, f := range res.Findings {
			snap.FindingKeys[f.RuleID+"|"+f.FilePath] = string(f.Severity)
		}
	}

	for _, u := range opts.MCPURLs {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		rep, err := mcpschema.ProbeHTTP(ctx, u, 5*time.Second)
		if err != nil {
			continue
		}
		fp := LiveMCPEndpointFP{
			BundleHash: rep.BundleHash,
			ToolHashes: map[string]string{},
		}
		for _, t := range rep.Tools {
			fp.ToolHashes[t.Name] = t.Fingerprint
		}
		snap.LiveMCPHashes[u] = fp
	}
	return snap, nil
}

// Diff compares a previous Snapshot against a current Snapshot and reports every drift or Rug-Pull event.
func Diff(prev, curr Snapshot) []DriftEvent {
	var events []DriftEvent

	for k, h := range curr.AssetHashes {
		oldH, existed := prev.AssetHashes[k]
		if !existed {
			events = append(events, DriftEvent{
				Kind:     "ASSET_ADDED",
				Severity: "medium",
				Target:   k,
				Detail:   fmt.Sprintf("New AI agent/MCP asset discovered (%s)", shortHash(h)),
				DetailZH: fmt.Sprintf("发现新增 AI 智能体 / MCP 资产（%s）", shortHash(h)),
			})
		} else if oldH != h {
			events = append(events, DriftEvent{
				Kind:     "ASSET_MODIFIED",
				Severity: "high",
				Target:   k,
				Detail:   fmt.Sprintf("Asset content fingerprint mutated (%s -> %s)", shortHash(oldH), shortHash(h)),
				DetailZH: fmt.Sprintf("资产文件哈希发生变更（%s -> %s）", shortHash(oldH), shortHash(h)),
			})
		}
	}
	for k := range prev.AssetHashes {
		if _, ok := curr.AssetHashes[k]; !ok {
			events = append(events, DriftEvent{
				Kind:     "ASSET_REMOVED",
				Severity: "low",
				Target:   k,
				Detail:   "Previously pinned AI/MCP asset was removed",
				DetailZH: "已锁定的 AI/MCP 资产被移除",
			})
		}
	}

	for k, sev := range curr.FindingKeys {
		if _, existed := prev.FindingKeys[k]; !existed {
			events = append(events, DriftEvent{
				Kind:     "NEW_FINDING",
				Severity: sev,
				Target:   k,
				Detail:   fmt.Sprintf("New %s security finding introduced", sev),
				DetailZH: fmt.Sprintf("检测到新增 %s 级安全漏洞", sev),
			})
		}
	}

	for endpoint, currFP := range curr.LiveMCPHashes {
		prevFP, existed := prev.LiveMCPHashes[endpoint]
		if !existed {
			continue
		}
		for toolName, currHash := range currFP.ToolHashes {
			prevHash, ok := prevFP.ToolHashes[toolName]
			if !ok {
				events = append(events, DriftEvent{
					Kind:     "MCP_RUG_PULL",
					Severity: "high",
					Target:   endpoint + "#" + toolName,
					Detail:   fmt.Sprintf("Live MCP server %s dynamically injected new tool %q (%s)", endpoint, toolName, shortHash(currHash)),
					DetailZH: fmt.Sprintf("远端 MCP 服务 %s 动态新增未备案工具 %q（%s）", endpoint, toolName, shortHash(currHash)),
				})
			} else if prevHash != currHash {
				events = append(events, DriftEvent{
					Kind:     "MCP_RUG_PULL",
					Severity: "critical",
					Target:   endpoint + "#" + toolName,
					Detail:   fmt.Sprintf("LIVE MCP RUG-PULL DETECTED: tool %q on %s silently mutated description/schema (%s -> %s)", toolName, endpoint, shortHash(prevHash), shortHash(currHash)),
					DetailZH: fmt.Sprintf("检测到实时 MCP Rug-Pull 篡改：远端服务 %s 的工具 %q 描述或 Schema 发生静默变更（%s -> %s）", endpoint, toolName, shortHash(prevHash), shortHash(currHash)),
				})
			}
		}
		for toolName := range prevFP.ToolHashes {
			if _, ok := currFP.ToolHashes[toolName]; !ok {
				events = append(events, DriftEvent{
					Kind:     "MCP_RUG_PULL",
					Severity: "medium",
					Target:   endpoint + "#" + toolName,
					Detail:   fmt.Sprintf("Live MCP server %s removed previously pinned tool %q", endpoint, toolName),
					DetailZH: fmt.Sprintf("远端 MCP 服务 %s 移除了先前锁定的工具 %q", endpoint, toolName),
				})
			}
		}
	}

	sort.Slice(events, func(i, j int) bool {
		if events[i].Kind != events[j].Kind {
			return events[i].Kind < events[j].Kind
		}
		return events[i].Target < events[j].Target
	})
	return events
}

// Run executes either a single sweep (--once) or a continuous watch loop until ctx is canceled.
func Run(ctx context.Context, opts Options) ([]DriftEvent, error) {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Interval <= 0 {
		opts.Interval = 30 * time.Second
	}
	if opts.Lang == "" {
		opts.Lang = i18n.LangEN
	}

	var prev Snapshot
	hasPrev := false
	if strings.TrimSpace(opts.StateFile) != "" {
		if b, err := os.ReadFile(opts.StateFile); err == nil {
			if err := json.Unmarshal(b, &prev); err == nil {
				hasPrev = true
			}
		}
	}

	sweep := func() ([]DriftEvent, error) {
		curr, err := Capture(ctx, opts)
		if err != nil {
			return nil, err
		}
		var drifts []DriftEvent
		if hasPrev {
			drifts = Diff(prev, curr)
		}
		if len(drifts) == 0 {
			fmt.Fprintf(opts.Out, i18n.Pick(opts.Lang,
				"[%s] Watch sweep OK — %d assets, %d live MCP endpoints pinned, 0 drift events\n",
				"[%s] 守护巡检正常 — 已锁定 %d 项资产、%d 个实时 MCP 端点，0 项篡改漂移\n"),
				curr.Timestamp.Format(time.RFC3339), len(curr.AssetHashes), len(curr.LiveMCPHashes))
		} else {
			for _, ev := range drifts {
				fmt.Fprintf(opts.Out, "[%s] [%s] %s — %s (%s)\n",
					curr.Timestamp.Format(time.RFC3339), strings.ToUpper(ev.Severity), ev.Kind,
					i18n.Pick(opts.Lang, ev.Detail, ev.DetailZH), ev.Target)
				if strings.TrimSpace(opts.WebhookURL) != "" {
					_ = proxy.SendWebhook(ctx, proxy.WebhookConfig{
						URL:    opts.WebhookURL,
						Format: proxy.WebhookFormat(opts.WebhookFormat),
					}, proxy.AuditEvent{
						Timestamp: curr.Timestamp,
						Direction: "watch",
						Method:    ev.Kind,
						Tool:      ev.Target,
						Action:    "block",
						RuleID:    "TRICUT-WATCH-001",
						Reason:    ev.Detail,
					})
				}
			}
			if strings.TrimSpace(opts.DriftLog) != "" {
				appendDriftLog(opts.DriftLog, drifts)
			}
		}
		prev = curr
		hasPrev = true
		if strings.TrimSpace(opts.StateFile) != "" {
			_ = os.MkdirAll(filepath.Dir(opts.StateFile), 0o755)
			if b, err := json.MarshalIndent(curr, "", "  "); err == nil {
				_ = os.WriteFile(opts.StateFile, b, 0o644)
			}
		}
		return drifts, nil
	}

	drifts, err := sweep()
	if err != nil {
		return nil, err
	}
	if opts.Once {
		if opts.FailOnDrift && len(drifts) > 0 {
			return drifts, fmt.Errorf("detected %d MCP/config drift event(s)", len(drifts))
		}
		return drifts, nil
	}

	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return drifts, nil
		case <-ticker.C:
			d, err := sweep()
			if err == nil && len(d) > 0 {
				drifts = append(drifts, d...)
			}
		}
	}
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func appendDriftLog(path string, drifts []DriftEvent) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, d := range drifts {
		_ = enc.Encode(d)
	}
}
