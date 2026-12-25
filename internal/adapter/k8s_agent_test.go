package adapter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestK8sAgentAdapter_DiscoverAndFilter(t *testing.T) {
	dir := t.TempDir()
	k8sDir := filepath.Join(dir, "deploy", "k8s")
	if err := os.MkdirAll(k8sDir, 0o755); err != nil {
		t.Fatal(err)
	}

	agentPod := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: mcp-agent-worker
spec:
  template:
    spec:
      automountServiceAccountToken: true
      hostPID: true
      containers:
        - name: mcp-server
          image: ghcr.io/acme/mcp-agent:latest
          securityContext:
            privileged: true
`
	if err := os.WriteFile(filepath.Join(k8sDir, "agent-deploy.yaml"), []byte(agentPod), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-AI Kubernetes Deployment should NOT be discovered
	nginxPod := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: frontend-nginx
spec:
  template:
    spec:
      containers:
        - name: nginx
          image: nginx:1.27-alpine
`
	if err := os.WriteFile(filepath.Join(k8sDir, "nginx.yaml"), []byte(nginxPod), 0o644); err != nil {
		t.Fatal(err)
	}

	assets, err := (K8sAgentAdapter{}).Discover(Context{RepoDirs: []string{dir}})
	if err != nil {
		t.Fatalf("Discover error: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("expected 1 AI K8s asset, got %d: %+v", len(assets), assets)
	}
	a := assets[0]
	if a.Adapter != "k8s-agent" || a.Kind != model.AssetContainer {
		t.Fatalf("unexpected asset metadata: %+v", a)
	}
	if a.Metadata["k8s_kind"] != "Deployment" {
		t.Fatalf("expected k8s_kind Deployment, got %v", a.Metadata["k8s_kind"])
	}
}
