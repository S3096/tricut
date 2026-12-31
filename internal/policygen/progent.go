package policygen

import (
	"fmt"
	"os"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/privpolicy"
	"github.com/S3096/tricut/internal/proxy"
	"github.com/S3096/tricut/internal/sandbox"
)

// CompileProgentPolicy compiles a scan result + optional historical proxy-audit.jsonl log into
// a v2.0.0 Progent-style symbolic privilege policy (`tricut.privilege/v2`).
func CompileProgentPolicy(res model.ScanResult, repoDir, auditLogPath, profile string, allowDomains, allowRecipients []string, allowNetwork bool, sandboxTarget string) (privpolicy.CompiledPolicy, error) {
	var obs []privpolicy.AuditObservation
	if trimmedAudit := strings.TrimSpace(auditLogPath); trimmedAudit != "" {
		if _, err := os.Stat(trimmedAudit); err != nil {
			return privpolicy.CompiledPolicy{}, fmt.Errorf("read audit log %s: %w", trimmedAudit, err)
		}
		events, err := proxy.ReadAuditEvents(trimmedAudit)
		if err != nil {
			return privpolicy.CompiledPolicy{}, fmt.Errorf("read audit log %s: %w", trimmedAudit, err)
		}
		obs = ObservationsFromAuditEvents(events)
	}
	return privpolicy.Compile(res, privpolicy.CompileOptions{
		RepoDir:           repoDir,
		Profile:           profile,
		Observations:      obs,
		AllowedDomains:    allowDomains,
		AllowedRecipients: allowRecipients,
		AllowNetwork:      allowNetwork,
		SandboxTarget:     sandboxTarget,
	}), nil
}

// ObservationsFromAuditEvents converts proxy JSONL audit events into privpolicy observations.
func ObservationsFromAuditEvents(events []proxy.AuditEvent) []privpolicy.AuditObservation {
	out := make([]privpolicy.AuditObservation, 0, len(events))
	for _, ev := range events {
		out = append(out, privpolicy.AuditObservation{
			Tool:               ev.Tool,
			Action:             ev.Action,
			RuleID:             ev.RuleID,
			ObservedDomains:    ev.ObservedDomains,
			ObservedRecipients: ev.ObservedRecipients,
			ObservedPaths:      ev.ObservedPaths,
		})
	}
	return out
}

// EmitCompiledBundle emits the full 4-file v2.0.0 enforcement bundle (YAML policy, Claude Code
// settings.json, matching OS kernel sandbox profile, and bilingual compilation report).
func EmitCompiledBundle(pol privpolicy.CompiledPolicy, res model.ScanResult, outDir, sandboxTargetOverride string) (privpolicy.BundleManifest, error) {
	target := strings.ToLower(strings.TrimSpace(sandboxTargetOverride))
	if target == "" || target == "auto" {
		target = strings.ToLower(strings.TrimSpace(pol.SandboxTarget))
	}
	if target == "auto" {
		target = ""
	}
	ws := pol.GeneratedFor
	if len(pol.AllowedWorkspaces) > 0 && strings.TrimSpace(pol.AllowedWorkspaces[0]) != "" {
		ws = pol.AllowedWorkspaces[0]
	}
	sbProf, err := sandbox.Generate(sandbox.Options{
		Target:       sandbox.Target(target),
		WorkspaceDir: ws,
		AllowNetwork: pol.AllowNetwork,
	}, res)
	if err != nil {
		return privpolicy.BundleManifest{}, err
	}
	return privpolicy.EmitBundle(pol, &privpolicy.EmittedSandbox{
		Target:    string(sbProf.Target),
		Filename:  sbProf.Filename,
		Content:   sbProf.Content,
		LaunchCmd: sbProf.LaunchCmd,
	}, outDir)
}
