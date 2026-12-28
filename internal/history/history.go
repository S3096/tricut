package history

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

// DefaultFile is the conventional append-only posture timeline JSONL path.
const DefaultFile = ".tricut/history.jsonl"

// Entry records one point-in-time security posture snapshot across commits or scans.
type Entry struct {
	Timestamp      time.Time `json:"timestamp"`
	Commit         string    `json:"commit,omitempty"`
	Branch         string    `json:"branch,omitempty"`
	Targets        []string  `json:"targets,omitempty"`
	Score          int       `json:"score"`
	Grade          string    `json:"grade"`
	Assets         int       `json:"assets"`
	Findings       int       `json:"findings"`
	Critical       int       `json:"critical"`
	High           int       `json:"high"`
	Medium         int       `json:"medium"`
	Low            int       `json:"low"`
	TrifectaChains int       `json:"trifecta_chains"`
	MinCutActions  int       `json:"min_cut_actions"`
	ToolVersion    string    `json:"tool_version,omitempty"`
}

// Record appends a posture snapshot from res into the JSONL history timeline at path.
func Record(path string, res model.ScanResult, repoDir string) (Entry, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultFile
	}
	ts := res.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	commit, branch := detectGitMeta(repoDir)
	entry := Entry{
		Timestamp:      ts.UTC(),
		Commit:         commit,
		Branch:         branch,
		Targets:        res.Targets,
		Score:          res.Score,
		Grade:          res.Grade,
		Assets:         res.Summary.TotalAssets,
		Findings:       res.Summary.TotalFindings,
		Critical:       res.Summary.BySeverity["critical"],
		High:           res.Summary.BySeverity["high"],
		Medium:         res.Summary.BySeverity["medium"],
		Low:            res.Summary.BySeverity["low"],
		TrifectaChains: res.Summary.TrifectaPathCount,
		MinCutActions:  len(res.MinCutPlan.Actions),
		ToolVersion:    res.ToolVersion,
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return entry, err
		}
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return entry, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return entry, err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return entry, err
	}
	return entry, nil
}

// Load reads up to limit most recent posture snapshots from path (returns empty slice if missing).
func Load(path string, limit int) ([]Entry, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultFile
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []Entry{}, nil
		}
		return nil, err
	}
	defer f.Close()

	var all []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err == nil {
			all = append(all, e)
		}
	}
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

// DemoEntries synthesizes a realistic 6-commit hardening journey for static `--demo-mode` showcases.
func DemoEntries(current model.ScanResult) []Entry {
	now := time.Now().UTC()
	curChains := current.Summary.TrifectaPathCount
	if curChains == 0 {
		curChains = 40
	}
	curFindings := current.Summary.TotalFindings
	if curFindings == 0 {
		curFindings = 26
	}
	return []Entry{
		{Timestamp: now.Add(-120 * time.Hour), Commit: "a1c4f02", Branch: "main", Score: 0, Grade: "F", Assets: current.Summary.TotalAssets, Findings: curFindings, Critical: 12, High: 10, TrifectaChains: curChains, MinCutActions: 2, ToolVersion: current.ToolVersion},
		{Timestamp: now.Add(-96 * time.Hour), Commit: "c8e12b9", Branch: "hardening/mcp", Score: 28, Grade: "F", Assets: current.Summary.TotalAssets, Findings: maxInt(curFindings-6, 4), Critical: 7, High: 8, TrifectaChains: maxInt(curChains-14, 0), MinCutActions: 2, ToolVersion: current.ToolVersion},
		{Timestamp: now.Add(-72 * time.Hour), Commit: "d4f90a1", Branch: "hardening/mcp", Score: 54, Grade: "D", Assets: current.Summary.TotalAssets, Findings: maxInt(curFindings-13, 3), Critical: 3, High: 5, TrifectaChains: maxInt(curChains-28, 0), MinCutActions: 1, ToolVersion: current.ToolVersion},
		{Timestamp: now.Add(-48 * time.Hour), Commit: "e7b31c5", Branch: "hardening/mincut", Score: 79, Grade: "C", Assets: current.Summary.TotalAssets, Findings: 5, Critical: 0, High: 3, TrifectaChains: 4, MinCutActions: 1, ToolVersion: current.ToolVersion},
		{Timestamp: now.Add(-24 * time.Hour), Commit: "f2a88d0", Branch: "hardening/mincut", Score: 94, Grade: "A", Assets: current.Summary.TotalAssets, Findings: 1, Critical: 0, High: 0, TrifectaChains: 0, MinCutActions: 0, ToolVersion: current.ToolVersion},
		{Timestamp: now, Commit: "HEAD", Branch: "demo-fixture", Score: current.Score, Grade: current.Grade, Assets: current.Summary.TotalAssets, Findings: current.Summary.TotalFindings, Critical: current.Summary.BySeverity["critical"], High: current.Summary.BySeverity["high"], TrifectaChains: current.Summary.TrifectaPathCount, MinCutActions: len(current.MinCutPlan.Actions), ToolVersion: current.ToolVersion},
	}
}

// RenderTerminal writes a bilingual posture trend table with Unicode sparkline & delta summary.
func RenderTerminal(w io.Writer, entries []Entry, lang i18n.Lang) {
	if len(entries) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang,
			"No scan history recorded yet. Run `tricut scan --record-history` to track posture trends.",
			"尚未记录历史安全态势。运行 `tricut scan --record-history` 开始按提交追踪评分演化。"))
		return
	}
	fmt.Fprintf(w, "\n%s (%d)\n", i18n.Pick(lang, "TRICUT POSTURE HISTORY TIMELINE", "TRICUT 安全态势演化时间线"), len(entries))
	fmt.Fprintln(w, strings.Repeat("─", 84))
	fmt.Fprintf(w, "  %-19s  %-8s  %-7s  %-5s  %-8s  %-8s  %-6s\n",
		"Timestamp (UTC)", "Commit", "Score", "Grade", "Findings", "Chains", "MinCut")
	for _, e := range entries {
		commit := e.Commit
		if commit == "" {
			commit = "-"
		}
		fmt.Fprintf(w, "  %-19s  %-8s  %3d/100  %-5s  %-8d  %-8d  %-6d\n",
			e.Timestamp.UTC().Format("2006-01-02 15:04:05"),
			commit, e.Score, e.Grade, e.Findings, e.TrifectaChains, e.MinCutActions)
	}
	fmt.Fprintln(w, strings.Repeat("─", 84))
	first, last := entries[0], entries[len(entries)-1]
	delta := last.Score - first.Score
	fmt.Fprintf(w, "  %s: %s   |   %s: %d -> %d (%+d)\n\n",
		i18n.Pick(lang, "Sparkline", "评分曲线"),
		buildSparkline(entries),
		i18n.Pick(lang, "Net Delta", "累计变化"),
		first.Score, last.Score, delta)
}

func buildSparkline(entries []Entry) string {
	bars := []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}
	var sb strings.Builder
	for _, e := range entries {
		idx := (e.Score * (len(bars) - 1)) / 100
		if idx < 0 {
			idx = 0
		}
		if idx >= len(bars) {
			idx = len(bars) - 1
		}
		sb.WriteRune(bars[idx])
	}
	return sb.String()
}

func detectGitMeta(repoDir string) (commit, branch string) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	runSafeGit := func(args ...string) (string, error) {
		full := append([]string{
			"-c", "core.hooksPath=/dev/null",
			"-c", "core.fsmonitor=false",
			"-c", "core.sshCommand=false",
			"-c", "protocol.ext.allow=never",
			"-C", repoDir,
		}, args...)
		cmd := exec.Command("git", full...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.Output()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := runSafeGit("rev-parse", "--short", "HEAD"); err == nil {
		commit = out
	}
	if out, err := runSafeGit("branch", "--show-current"); err == nil {
		branch = out
	}
	return commit, branch
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
