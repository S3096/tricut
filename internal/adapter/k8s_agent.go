package adapter

import (
	"io/fs"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

// K8sAgentAdapter discovers Kubernetes Pod, Deployment, StatefulSet, DaemonSet, Job,
// CronJob, and RBAC manifests deploying AI agents, MCP servers, LLM gateways, or vector DBs.
type K8sAgentAdapter struct{}

func (K8sAgentAdapter) Name() string { return "k8s-agent" }

var (
	reK8sAPIVersion = regexp.MustCompile(`(?m)^apiVersion:\s*[A-Za-z0-9./_-]+`)
	reK8sKind       = regexp.MustCompile(`(?m)^kind:\s*(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet|ClusterRoleBinding|RoleBinding)\b`)
	k8sAIHints      = []string{
		"mcp", "agent", "openclaw", "dify", "ollama", "vllm", "litellm",
		"langchain", "langgraph", "crewai", "autogen", "qdrant", "chroma",
		"milvus", "weaviate", "claude", "codex", "llm",
	}
)

func (a K8sAgentAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
				return nil
			}
			// Skip Docker Compose and GitHub Workflows (handled by dedicated adapters).
			normRel := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))
			if strings.Contains(lower, "compose") || strings.Contains(normRel, ".github/workflows/") || isExampleDirPath(rel) {
				return nil
			}

			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			masked := sourcemask.MaskCommentsForPath(content, path)
			if !reK8sAPIVersion.MatchString(masked) || !reK8sKind.MatchString(masked) {
				return nil
			}
			contentLower := strings.ToLower(masked)
			isAI := false
			for _, hint := range k8sAIHints {
				if strings.Contains(contentLower, hint) {
					isAI = true
					break
				}
			}
			if !isAI {
				return nil
			}

			capSet := map[model.Capability]bool{}
			if strings.Contains(contentLower, "privileged: true") ||
				strings.Contains(contentLower, "hostpid: true") ||
				strings.Contains(contentLower, "hostipc: true") ||
				strings.Contains(contentLower, "sys_admin") ||
				strings.Contains(contentLower, "docker.sock") {
				capSet[model.CapCodeExec] = true
				capSet[model.CapPrivateData] = true
			}
			if strings.Contains(contentLower, "automountserviceaccounttoken: true") ||
				strings.Contains(contentLower, "hostpath:") ||
				strings.Contains(contentLower, "cluster-admin") {
				capSet[model.CapPrivateData] = true
			}
			if strings.Contains(contentLower, "hostnetwork: true") ||
				strings.Contains(contentLower, "loadbalancer") ||
				strings.Contains(contentLower, "nodeport") {
				capSet[model.CapNetworkListen] = true
				capSet[model.CapUntrustedInput] = true
			}

			kindMatch := reK8sKind.FindStringSubmatch(content)
			k8sKind := "Manifest"
			if len(kindMatch) > 1 {
				k8sKind = kindMatch[1]
			}

			assets = append(assets, model.Asset{
				ID:           SafeID("k8s-agent", rel),
				Kind:         model.AssetContainer,
				Adapter:      a.Name(),
				Name:         rel,
				Path:         path,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: sortedCaps(capSet),
				RawHash:      hash,
				Content:      content,
				Metadata:     map[string]any{"subtype": "kubernetes", "k8s_kind": k8sKind},
			})
			return nil
		})
	}
	return assets, nil
}
