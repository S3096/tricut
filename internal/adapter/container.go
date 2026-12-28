package adapter

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// ContainerAdapter inspects Docker Compose files and Dockerfiles deploying AI agents,
// LLM servers (Ollama, vLLM, OpenClaw, Dify, n8n, MCP), or unsafe host mounts.
type ContainerAdapter struct{}

func (ContainerAdapter) Name() string { return "container" }

var aiContainerHints = []string{
	"openclaw", "dify", "n8n", "ollama", "vllm", "litellm", "mcp",
	"langgraph", "langchain", "crewai", "autogen", "claude", "codex", "agent",
	"qdrant", "chromadb", "chroma", "milvus", "weaviate", "pgvector",
}

func (a ContainerAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			isCompose := (strings.Contains(lower, "compose") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")))
			isDocker := lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.")
			isDevCon := lower == "devcontainer.json" || lower == ".devcontainer.json"
			if !isCompose && !isDocker && !isDevCon {
				return nil
			}
			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			contentLower := strings.ToLower(content)
			if isDevCon {
				capSet := map[model.Capability]bool{}
				if strings.Contains(contentLower, "--privileged") ||
					strings.Contains(contentLower, `"privileged": true`) ||
					strings.Contains(contentLower, `"privileged":true`) ||
					strings.Contains(contentLower, "docker.sock") ||
					strings.Contains(contentLower, "sys_admin") ||
					strings.Contains(contentLower, "--pid=host") ||
					strings.Contains(contentLower, "--net=host") {
					capSet[model.CapCodeExec] = true
					capSet[model.CapPrivateData] = true
				}
				if strings.Contains(contentLower, "initializecommand") ||
					strings.Contains(contentLower, "oncreatecommand") ||
					strings.Contains(contentLower, "postcreatecommand") ||
					strings.Contains(contentLower, "poststartcommand") {
					capSet[model.CapCodeExec] = true
					capSet[model.CapUntrustedInput] = true
				}
				if strings.Contains(contentLower, ".ssh") ||
					strings.Contains(contentLower, ".aws") ||
					strings.Contains(contentLower, ".kube") ||
					strings.Contains(contentLower, ".gnupg") ||
					strings.Contains(contentLower, "source=/,") {
					capSet[model.CapPrivateData] = true
				}
				assets = append(assets, model.Asset{
					ID:           SafeID("devcontainer", rel),
					Kind:         model.AssetContainer,
					Adapter:      a.Name(),
					Name:         rel,
					Path:         path,
					Scope:        "repo",
					TrustLevel:   model.TrustProject,
					Capabilities: sortedCaps(capSet),
					RawHash:      hash,
					Content:      content,
					Metadata:     map[string]any{"subtype": "devcontainer"},
				})
				return nil
			}
			isAIRelated := false
			for _, h := range aiContainerHints {
				if strings.Contains(contentLower, h) {
					isAIRelated = true
					break
				}
			}
			// Always audit AI-related containers, or compose files mounting docker.sock / privileged mode.
			if !isAIRelated && !strings.Contains(contentLower, "docker.sock") && !strings.Contains(contentLower, "privileged: true") {
				return nil
			}

			capSet := map[model.Capability]bool{}
			if strings.Contains(contentLower, "docker.sock") || strings.Contains(contentLower, "privileged: true") {
				capSet[model.CapCodeExec] = true
				capSet[model.CapPrivateData] = true
			}
			if strings.Contains(contentLower, "0.0.0.0:") ||
				(strings.Contains(contentLower, "18789:18789") && !strings.Contains(contentLower, "127.0.0.1:18789:18789")) ||
				(strings.Contains(contentLower, "11434:11434") && !strings.Contains(contentLower, "127.0.0.1:11434:11434")) {
				capSet[model.CapNetworkListen] = true
				capSet[model.CapUntrustedInput] = true
			}
			if strings.Contains(contentLower, "/.ssh") || strings.Contains(contentLower, "/.aws") || strings.Contains(contentLower, "- /:/") {
				capSet[model.CapPrivateData] = true
			}

			assets = append(assets, model.Asset{
				ID:           SafeID("container", rel),
				Kind:         model.AssetContainer,
				Adapter:      a.Name(),
				Name:         rel,
				Path:         path,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: sortedCaps(capSet),
				RawHash:      hash,
				Content:      content,
			})
			return nil
		})
	}
	return assets, nil
}

// AgentCodeAdapter scans Python / TypeScript AI agent framework code (LangChain, LangGraph,
// CrewAI, AutoGen, MCP SDK) for unsafe execution tools and unvalidated delegation.
type AgentCodeAdapter struct{}

func (AgentCodeAdapter) Name() string { return "agentcode" }

var agentFrameworkImports = []string{
	"langchain", "langgraph", "crewai", "autogen", "smolagents",
	"pydantic_ai", "modelcontextprotocol", "fastmcp", "mcp.server", "mcp.client",
	"mcp/server", "mcp/client", "mcp_server", "mcpserver", "clientsession",
	"stdio_client", "sse_client", "streamablehttp", "openai_agents",
	"qdrant_client", "chromadb", "pymilvus", "weaviate", "llama_index",
}

func hasSecuritySurfaceHint(lower string) bool {
	// Electron external-link handler, protocol allowlist, or sandboxed iframe allow-popups surface
	if (strings.Contains(lower, "setwindowopenhandler") && strings.Contains(lower, "openexternal")) ||
		strings.Contains(lower, "opensafeexternal") ||
		(strings.Contains(lower, "allow-popups") && strings.Contains(lower, "sandbox")) {
		return true
	}
	// HITL / Markdown JSON code-fence rendering surface
	if strings.Contains(lower, "dangerouslysetinnerhtml") && strings.Contains(lower, "json.stringify") {
		return true
	}
	// Custom Python AST-walking sandbox surface
	if strings.Contains(lower, "ast.parse") && strings.Contains(lower, "ast.attribute") && strings.Contains(lower, "getattr(") {
		return true
	}
	// MCP stdio config launcher / network MCP config URL validator surface
	if strings.Contains(lower, "stdioserverparameters") || strings.Contains(lower, "stdioclienttransport") ||
		((strings.Contains(lower, "mcp_config") || strings.Contains(lower, "connection_url")) &&
			(strings.Contains(lower, "urlsplit") || strings.Contains(lower, "urlparse") || strings.Contains(lower, "new url("))) {
		return true
	}
	// Explicit cloud-metadata / private-IP SSRF guard module (including standalone validator modules)
	if isRepoSSRFGuardFile(lower) &&
		(strings.Contains(lower, "def ") || strings.Contains(lower, "function ") ||
			strings.Contains(lower, "ipaddress") || strings.Contains(lower, "getaddrinfo") ||
			strings.Contains(lower, "fetch(") || strings.Contains(lower, "requests.") || strings.Contains(lower, "httpx.") ||
			strings.Contains(lower, "undici") || strings.Contains(lower, "urllib") || strings.Contains(lower, "new url(") ||
			strings.Contains(lower, "urlparse(") || strings.Contains(lower, "urlsplit(") || strings.Contains(lower, "playwright") ||
			strings.Contains(lower, "page.goto")) {
		return true
	}
	return false
}

func hasOutboundHTTPCall(lower string) bool {
	return strings.Contains(lower, "fetch(") ||
		strings.Contains(lower, "requests.get(") ||
		strings.Contains(lower, "requests.post(") ||
		strings.Contains(lower, "requests.request(") ||
		strings.Contains(lower, "httpx.get(") ||
		strings.Contains(lower, "httpx.post(") ||
		strings.Contains(lower, "urllib.request.urlopen(") ||
		strings.Contains(lower, "axios.get(") ||
		strings.Contains(lower, "undici.request(") ||
		strings.Contains(lower, "page.goto(") ||
		strings.Contains(lower, "driver.get(")
}

func isRepoSSRFGuardFile(lower string) bool {
	return strings.Contains(lower, "169.254.169.254") ||
		strings.Contains(lower, "metadata.google.internal") ||
		strings.Contains(lower, "isprivateip") ||
		strings.Contains(lower, "isprivateaddress") ||
		strings.Contains(lower, "is_private_ip") ||
		strings.Contains(lower, "url_resolves_to_public") ||
		strings.Contains(lower, "isblockedmetadata") ||
		strings.Contains(lower, "guarded_http") ||
		strings.Contains(lower, "validate_url") ||
		strings.Contains(lower, "assertpublicurl") ||
		strings.Contains(lower, "validate_egress") ||
		strings.Contains(lower, "is_safe_upstream") ||
		strings.Contains(lower, "block_private_ips") ||
		strings.Contains(lower, `hooks["response"]`) ||
		strings.Contains(lower, `hooks['response']`)
}

var goMCPSDKImports = []string{
	"github.com/mark3labs/mcp-go",
	"github.com/modelcontextprotocol/go-sdk",
	"github.com/metoro-io/mcp-golang",
}

// isTestCodePath skips standard unit-test files and test fixture directories so
// synthetic test cases inside SDK repositories are not flagged as production MCP servers.
func isTestCodePath(rel, nameLower string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(rel))
	if strings.Contains(norm, "/tests/") || strings.Contains(norm, "/__tests__/") ||
		strings.Contains(norm, "/test/") || strings.Contains(norm, "/testdata/") ||
		strings.Contains(norm, "/test-servers/") || strings.Contains(norm, "/__mocks__/") ||
		strings.Contains(norm, "/e2e/") || strings.Contains(norm, "/evals/") ||
		strings.Contains(norm, "/examples/") || strings.Contains(norm, "/website/") ||
		strings.Contains(norm, "/cdn/") || strings.Contains(norm, "/swagger-ui/") {
		return true
	}
	return strings.HasSuffix(nameLower, "_test.go") ||
		strings.HasSuffix(nameLower, "_test.rs") ||
		strings.HasSuffix(nameLower, "_test.py") ||
		strings.HasPrefix(nameLower, "test_") && strings.HasSuffix(nameLower, ".py") ||
		nameLower == "conftest.py" ||
		strings.HasSuffix(nameLower, ".test.ts") ||
		strings.HasSuffix(nameLower, ".test.js") ||
		strings.HasSuffix(nameLower, ".test.tsx") ||
		strings.HasSuffix(nameLower, ".test.jsx") ||
		strings.HasSuffix(nameLower, ".spec.ts") ||
		strings.HasSuffix(nameLower, ".spec.js") ||
		strings.HasSuffix(nameLower, ".min.js") ||
		strings.HasSuffix(nameLower, ".bundle.js") ||
		strings.HasSuffix(nameLower, "test.java") ||
		strings.HasSuffix(nameLower, "test.kt")
}

func (a AgentCodeAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	for _, repo := range ctx.RepoDirs {
		type siblingCandidate struct {
			path, rel, ext, content, hash, lower string
		}
		var repoAssets []model.Asset
		var httpSiblings []siblingCandidate
		repoHasAIOrMCP := false
		repoHasSSRFGuard := false

		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			nameLower := strings.ToLower(d.Name())
			if isTestCodePath(rel, nameLower) || strings.HasSuffix(nameLower, ".d.ts") {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(nameLower))
			if ext == ".go" {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				// Verify real Go import declaration via stdlib go/parser (ImportsOnly) so
				// string literals or test payloads never trigger false positives.
				isGoMCP := false
				if f, perr := parser.ParseFile(token.NewFileSet(), path, content, parser.ImportsOnly); perr == nil {
					for _, spec := range f.Imports {
						impPath, err := strconv.Unquote(spec.Path.Value)
						if err != nil {
							continue
						}
						for _, sdk := range goMCPSDKImports {
							if strings.HasPrefix(impPath, sdk) {
								isGoMCP = true
								break
							}
						}
						if isGoMCP {
							break
						}
					}
				}
				if !isGoMCP {
					return nil
				}
				capSet := map[model.Capability]bool{}
				meta := map[string]any{"lang": "go", "framework": "go-mcp-sdk", "repo_root": repo}
				if strings.Contains(content, "handoff") || strings.Contains(content, "tasks/send") {
					meta["delegates"] = true
				}
				if strings.Contains(content, `"os/exec"`) || strings.Contains(content, "exec.Command") {
					capSet[model.CapCodeExec] = true
				}
				if strings.Contains(content, "http.Post(") || strings.Contains(content, "http.DefaultClient.Do") || strings.Contains(content, "net.Dial(") {
					capSet[model.CapExfiltration] = true
				}
				if strings.Contains(content, "os.Environ()") || strings.Contains(content, ".ssh/") || strings.Contains(content, `".env"`) {
					capSet[model.CapPrivateData] = true
				}
				repoHasAIOrMCP = true
				repoAssets = append(repoAssets, model.Asset{
					ID:           SafeID("agentcode", rel),
					Kind:         model.AssetWorkflow,
					Adapter:      a.Name(),
					Name:         rel,
					Path:         path,
					Scope:        "repo",
					TrustLevel:   model.TrustProject,
					Capabilities: sortedCaps(capSet),
					RawHash:      hash,
					Content:      content,
					Metadata:     meta,
				})
				return nil
			}
			if ext == ".rs" {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				lowerRS := strings.ToLower(content)
				if !(strings.Contains(lowerRS, "rmcp") || strings.Contains(lowerRS, "mcp_server") || (strings.Contains(lowerRS, "#[tool(") && strings.Contains(lowerRS, "mcp"))) {
					return nil
				}
				capSet := map[model.Capability]bool{}
				if strings.Contains(content, "Command::new") || strings.Contains(content, "std::process") || strings.Contains(content, "tokio::process") {
					capSet[model.CapCodeExec] = true
				}
				if strings.Contains(content, "reqwest") || strings.Contains(content, "TcpStream") {
					capSet[model.CapExfiltration] = true
				}
				if strings.Contains(content, "std::env::vars") || strings.Contains(content, ".ssh/") || strings.Contains(content, `".env"`) {
					capSet[model.CapPrivateData] = true
				}
				repoHasAIOrMCP = true
				repoAssets = append(repoAssets, model.Asset{
					ID:           SafeID("agentcode", rel),
					Kind:         model.AssetWorkflow,
					Adapter:      a.Name(),
					Name:         rel,
					Path:         path,
					Scope:        "repo",
					TrustLevel:   model.TrustProject,
					Capabilities: sortedCaps(capSet),
					RawHash:      hash,
					Content:      content,
					Metadata:     map[string]any{"lang": "rust", "framework": "rmcp", "repo_root": repo},
				})
				return nil
			}
			if ext == ".java" || ext == ".kt" {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				if !(strings.Contains(content, "org.springframework.ai") || strings.Contains(content, "io.modelcontextprotocol")) {
					return nil
				}
				langName := "java"
				if ext == ".kt" {
					langName = "kotlin"
				}
				capSet := map[model.Capability]bool{}
				if strings.Contains(content, "ProcessBuilder") || strings.Contains(content, "Runtime.getRuntime().exec") {
					capSet[model.CapCodeExec] = true
				}
				if strings.Contains(content, "HttpClient") || strings.Contains(content, "HttpURLConnection") || strings.Contains(content, "RestTemplate") || strings.Contains(content, "WebClient") {
					capSet[model.CapExfiltration] = true
				}
				if strings.Contains(content, "System.getenv()") || strings.Contains(content, ".ssh/") || strings.Contains(content, `".env"`) {
					capSet[model.CapPrivateData] = true
				}
				repoHasAIOrMCP = true
				repoAssets = append(repoAssets, model.Asset{
					ID:           SafeID("agentcode", rel),
					Kind:         model.AssetWorkflow,
					Adapter:      a.Name(),
					Name:         rel,
					Path:         path,
					Scope:        "repo",
					TrustLevel:   model.TrustProject,
					Capabilities: sortedCaps(capSet),
					RawHash:      hash,
					Content:      content,
					Metadata:     map[string]any{"lang": langName, "framework": "spring-ai-mcp", "repo_root": repo},
				})
				return nil
			}
			if ext != ".py" && ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" && ext != ".mjs" {
				return nil
			}
			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			lower := strings.ToLower(content)
			if isRepoSSRFGuardFile(lower) {
				repoHasSSRFGuard = true
			}
			isAgentCode := false
			for _, imp := range agentFrameworkImports {
				if strings.Contains(lower, imp) {
					isAgentCode = true
					repoHasAIOrMCP = true
					break
				}
			}
			if !isAgentCode && hasSecuritySurfaceHint(lower) {
				isAgentCode = true
			}
			if !isAgentCode {
				// Keep lightweight candidate reference only if it performs outbound HTTP calls,
				// so intra-repo SSRF sibling bypass analysis can inspect it when the same repo
				// both contains AI/MCP code and defines an SSRF guard.
				if hasOutboundHTTPCall(lower) {
					httpSiblings = append(httpSiblings, siblingCandidate{
						path: path, rel: rel, ext: ext, content: content, hash: hash, lower: lower,
					})
				}
				return nil
			}

			capSet := map[model.Capability]bool{}
			if strings.Contains(lower, "pythonrepl") || strings.Contains(lower, "shelltool") ||
				strings.Contains(lower, "allow_dangerous_code=true") || strings.Contains(lower, "allow_code_execution=true") ||
				strings.Contains(lower, "subprocess") {
				capSet[model.CapCodeExec] = true
			}
			if strings.Contains(lower, "requests.post") || strings.Contains(lower, "httpx.") || strings.Contains(lower, "fetch(") {
				capSet[model.CapExfiltration] = true
			}
			if strings.Contains(lower, "os.environ") || strings.Contains(lower, "dotenv") || strings.Contains(lower, ".ssh") {
				capSet[model.CapPrivateData] = true
			}

			repoAssets = append(repoAssets, model.Asset{
				ID:           SafeID("agentcode", rel),
				Kind:         model.AssetWorkflow,
				Adapter:      a.Name(),
				Name:         rel,
				Path:         path,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: sortedCaps(capSet),
				RawHash:      hash,
				Content:      content,
				Metadata:     map[string]any{"lang": strings.TrimPrefix(ext, "."), "repo_root": repo},
			})
			return nil
		})

		if repoHasAIOrMCP && repoHasSSRFGuard {
			for _, sib := range httpSiblings {
				repoAssets = append(repoAssets, model.Asset{
					ID:         SafeID("agentcode", sib.rel),
					Kind:       model.AssetWorkflow,
					Adapter:    a.Name(),
					Name:       sib.rel,
					Path:       sib.path,
					Scope:      "repo",
					TrustLevel: model.TrustProject,
					RawHash:    sib.hash,
					Content:    sib.content,
					Metadata:   map[string]any{"lang": strings.TrimPrefix(sib.ext, "."), "repo_root": repo, "sibling_guard_scope": true},
				})
			}
		}
		assets = append(assets, repoAssets...)
	}
	return assets, nil
}
