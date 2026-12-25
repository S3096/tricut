package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/remediate"
)

func TestK8sAgentPodEscapeDetectionAndAutoFix(t *testing.T) {
	dir := t.TempDir()
	k8sPath := filepath.Join(dir, "k8s-agent.yaml")
	raw := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: mcp-agent
spec:
  template:
    spec:
      automountServiceAccountToken: true
      hostPID: true
      containers:
        - name: agent
          image: ghcr.io/acme/mcp-agent:v1
          securityContext:
            privileged: true
`
	if err := os.WriteFile(k8sPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	found := false
	for _, f := range res.Findings {
		if f.RuleID == "TRICUT-K8S-002-agent-pod-escape" && f.AutoFixID == "k8s-disable-automount-sa" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected TRICUT-K8S-002-agent-pod-escape with autofix_id k8s-disable-automount-sa, got %+v", res.Findings)
	}

	fixRes, err := remediate.Apply(res.Findings, filepath.Join(dir, ".snaps"), false)
	if err != nil {
		t.Fatalf("remediate.Apply failed: %v", err)
	}
	if len(fixRes.Changes) != 1 {
		t.Fatalf("expected 1 remediated file, got %d", len(fixRes.Changes))
	}
	afterBytes, err := os.ReadFile(k8sPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	if strings.Contains(after, "automountServiceAccountToken: true") ||
		strings.Contains(after, "privileged: true") ||
		strings.Contains(after, "hostPID: true") {
		t.Fatalf("expected all pod escape flags disabled, got:\n%s", after)
	}
	// Re-scan after autofix must report 0 K8S-002 findings.
	res2, err := Run(Options{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("re-scan failed: %v", err)
	}
	for _, f := range res2.Findings {
		if f.RuleID == "TRICUT-K8S-002-agent-pod-escape" {
			t.Fatalf("expected TRICUT-K8S-002 cleared after autofix, still got %+v", f)
		}
	}
}
