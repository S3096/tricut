package adapter

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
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
			if isExampleDirPath(rel) {
				return nil
			}
			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			masked := sourcemask.MaskCommentsForPath(content, path)
			contentLower := strings.ToLower(masked)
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
	// Electron external-link handler, protocol allowlist, preload/IPC isolation, session CORS, or sandboxed iframe allow-popups surface
	if (strings.Contains(lower, "setwindowopenhandler") && strings.Contains(lower, "openexternal")) ||
		strings.Contains(lower, "opensafeexternal") ||
		((strings.Contains(lower, "normalizelinkurl") || strings.Contains(lower, "normalizeexternalurl") || strings.Contains(lower, "issafeexternalurl") || strings.Contains(lower, "isallowedexternalurl")) && strings.Contains(lower, "function ")) ||
		(strings.Contains(lower, "allow-popups") && strings.Contains(lower, "sandbox")) ||
		strings.Contains(lower, "ipcrenderer") ||
		strings.Contains(lower, "ipcmain.handle") || strings.Contains(lower, "ipcmain.on") ||
		strings.Contains(lower, "process.contextisolated") || strings.Contains(lower, "registerpreloadscript") ||
		(strings.Contains(lower, "onheadersreceived") && strings.Contains(lower, "access-control-allow-origin")) {
		return true
	}
	// Diagram securityLevel:'loose', IDE webview command URIs, live-document innerHTML, & unsanitized marked HTML export
	if (strings.Contains(lower, "securitylevel") && strings.Contains(lower, "loose")) ||
		strings.Contains(lower, "enablecommanduris") ||
		(strings.Contains(lower, "document.createelement") && strings.Contains(lower, ".innerhtml")) ||
		((strings.Contains(lower, "marked.parse(") || strings.Contains(lower, "marked(")) &&
			(strings.Contains(lower, "<!doctype html>") || strings.Contains(lower, "text/html") || strings.Contains(lower, "exporthtml") || strings.Contains(lower, "exporttohtml") || strings.Contains(lower, "buildhtmldocument"))) {
		return true
	}
	// Loopback self-hop auth-tier bypass, scoped-role RPC auth asymmetry, & dev-server/loopback auth proxy surfaces
	if strings.Contains(lower, "isloopbackrequest") || strings.Contains(lower, "isloopback") ||
		strings.Contains(lower, "islocalrequest") || strings.Contains(lower, "is_loopback_request") ||
		strings.Contains(lower, "isforeignloopbackrequest") ||
		strings.Contains(lower, "allowedhosts") || strings.Contains(lower, "disablehostcheck") ||
		((strings.Contains(lower, "nexturl.origin") || strings.Contains(lower, "x-forwarded-for") || strings.Contains(lower, "x-real-ip")) &&
			(strings.Contains(lower, "fetch(") || strings.Contains(lower, "httpx."))) ||
		strings.Contains(lower, "runnow") || strings.Contains(lower, "rerun") || strings.Contains(lower, "executenow") || strings.Contains(lower, "run_now") ||
		strings.Contains(lower, "enforcerole") || strings.Contains(lower, "checkcaller") || strings.Contains(lower, "conversationid") ||
		((strings.Contains(lower, "createserver") || strings.Contains(lower, "express()") || strings.Contains(lower, "fastify()") || strings.Contains(lower, "new hono") || strings.Contains(lower, "fastapi(") || strings.Contains(lower, "aiohttp.web")) &&
			(strings.Contains(lower, "x-api-key") || strings.Contains(lower, "authorization") || strings.Contains(lower, "session_api_key"))) {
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
	// Deno FaaS code-execution sandbox surface
	if strings.Contains(lower, "deno.command") && (strings.Contains(lower, "--allow-all") || strings.Contains(lower, `"-a"`) || strings.Contains(lower, `'-a'`)) {
		return true
	}
	// VS Code extension trusted MarkdownString surface & WebExtension Shadow DOM HITL overlay surface
	if (strings.Contains(lower, "markdownstring") && strings.Contains(lower, "istrusted")) ||
		strings.Contains(lower, "createshadowrootui") ||
		(strings.Contains(lower, "attachshadow") && (strings.Contains(lower, "approve") || strings.Contains(lower, "confirm") || strings.Contains(lower, "permission") || strings.Contains(lower, "consent"))) {
		return true
	}
	// OAuth 2.1 DCR redirect_uri scheme validation & SPA redirect sink
	if (strings.Contains(lower, "redirect_uris") && (strings.Contains(lower, "anyurl") || strings.Contains(lower, "register"))) ||
		((strings.Contains(lower, "window.location.replace(") || strings.Contains(lower, "window.location.assign(")) &&
			(strings.Contains(lower, "redirect_url") || strings.Contains(lower, "redirecturl"))) {
		return true
	}
	// Agent shell permission classifier & stdio MCP launcher allowlist surface
	if (strings.Contains(lower, "safe_commands") || strings.Contains(lower, "read_only_commands") || strings.Contains(lower, "is_read_only")) &&
		(strings.Contains(lower, "cmd") || strings.Contains(lower, "shlex") || strings.Contains(lower, "tree_sitter") || strings.Contains(lower, "tree-sitter") || strings.Contains(lower, "printf")) {
		return true
	}
	// FastAPI / gateway cross-route auth & standalone symmetric crypto helper surface (including lazy-mounted routers & app auth middleware)
	if (strings.Contains(lower, "fastapi") && strings.Contains(lower, "add_middleware")) ||
		((strings.Contains(lower, "apirouter") || strings.Contains(lower, "@app.") || strings.Contains(lower, "@router.")) &&
			(strings.Contains(lower, "depends(") || strings.Contains(lower, "security(") || strings.Contains(lower, "x-user-id") || strings.Contains(lower, "header(") ||
				strings.Contains(lower, "decrypt") || strings.Contains(lower, "encrypt") || strings.Contains(lower, "from "))) ||
		((strings.Contains(lower, "def encrypt_") || strings.Contains(lower, "function encrypt")) &&
			(strings.Contains(lower, "def decrypt_") || strings.Contains(lower, "function decrypt"))) {
		return true
	}
	// Asymmetric file storage upload/download manager surface
	if (strings.Contains(lower, "realpath") || strings.Contains(lower, "startswith") || strings.Contains(lower, "commonpath")) &&
		(strings.Contains(lower, "upload") || strings.Contains(lower, "save_file") || strings.Contains(lower, "savefile") ||
			strings.Contains(lower, "store_file") || strings.Contains(lower, "storefile") || strings.Contains(lower, "writeuploadedfile")) {
		return true
	}
	// Host-side git workspace hardening / subprocess CLI argument unpacking / PowerShell quoting / Windows cmd start surface
	if strings.Contains(lower, "core.hookspath") || strings.Contains(lower, "git_config_nosystem") ||
		(strings.Contains(lower, "subprocess") && (strings.Contains(lower, ".extend(") || strings.Contains(lower, `["git"`) || strings.Contains(lower, `['git'`))) ||
		((strings.Contains(lower, "powershell") || strings.Contains(lower, "pwsh") || strings.Contains(lower, "ps1")) && (strings.Contains(lower, "-command") || strings.Contains(lower, `"-c"`) || strings.Contains(lower, `'-c'`) || strings.Contains(lower, `"/c"`) || strings.Contains(lower, "replace(") || strings.Contains(lower, "replaceall(") || strings.Contains(lower, "quotestate") || strings.Contains(lower, "quote_state"))) ||
		((strings.Contains(lower, `"/c"`) || strings.Contains(lower, `'/c'`)) && (strings.Contains(lower, `"start"`) || strings.Contains(lower, `'start'`))) {
		return true
	}
	// Browser / WebDriver BiDi / CDP protocol bridge, MV3 extension DNR/subframe guards, & local WebSocket daemon surface
	if strings.Contains(lower, "blocked_protocols") || strings.Contains(lower, "blocked_schemes") ||
		strings.Contains(lower, "forbidden_protocols") || strings.Contains(lower, "forbidden_schemes") ||
		strings.Contains(lower, "disallowed_protocols") || strings.Contains(lower, "disallowed_schemes") ||
		strings.Contains(lower, "denied_protocols") || strings.Contains(lower, "denied_schemes") ||
		strings.Contains(lower, "unsafe_protocols") || strings.Contains(lower, "unsafe_schemes") ||
		strings.Contains(lower, "bidi_send") || strings.Contains(lower, "handle_bidi") ||
		strings.Contains(lower, "handlebidisend") || strings.Contains(lower, "bidisend") ||
		strings.Contains(lower, "sendbidicommand") || strings.Contains(lower, "forwardbidi") ||
		strings.Contains(lower, "handlecdpsend") || strings.Contains(lower, "cdpsend") ||
		strings.Contains(lower, "sendcdpcommand") || strings.Contains(lower, "forwardcdp") ||
		strings.Contains(lower, "send_cdp") || strings.Contains(lower, "cdp_send") ||
		strings.Contains(lower, "browsingcontext") ||
		strings.Contains(lower, "declarativenetrequest") ||
		(strings.Contains(lower, "resourcetypes") && strings.Contains(lower, "regexfilter")) ||
		strings.Contains(lower, "--remote-allow-origins") ||
		strings.Contains(lower, "--enable-unsafe-extension-debugging") ||
		strings.Contains(lower, "connect_over_cdp") ||
		strings.Contains(lower, "websocketdebuggerurl") ||
		(strings.Contains(lower, "mainframe") && (strings.Contains(lower, "urlpolicy") || strings.Contains(lower, "allowed(") || strings.Contains(lower, "blocked"))) ||
		(strings.Contains(lower, "parentframeid") && strings.Contains(lower, "frame")) ||
		((strings.Contains(lower, "decidewrite") || strings.Contains(lower, "checkwritepolicy") || strings.Contains(lower, "evaluatewritepolicy")) && (strings.Contains(lower, "taburl") || strings.Contains(lower, "tab.url"))) ||
		(strings.Contains(lower, "allow_file_access") && strings.Contains(lower, "file")) ||
		strings.Contains(lower, "fetch_file_url") || strings.Contains(lower, "load_file_url") || strings.Contains(lower, "read_file_url") ||
		((strings.Contains(lower, `"/admin`) || strings.Contains(lower, `'/admin`)) && (strings.Contains(lower, "127.0.0.1") || strings.Contains(lower, "localhost") || strings.Contains(lower, "fastapi") || strings.Contains(lower, "createserver"))) ||
		((strings.Contains(lower, "websocketserver") || strings.Contains(lower, "websockets.serve") || strings.Contains(lower, "@app.websocket")) &&
			(strings.Contains(lower, "spawn(") || strings.Contains(lower, "spawnsync(") || strings.Contains(lower, "execfile(") || strings.Contains(lower, "execfilesync(") ||
				strings.Contains(lower, "allowunauthenticated") || strings.Contains(lower, "allow_unauthenticated") || strings.Contains(lower, "authmode") || strings.Contains(lower, "local_auth_mode"))) {
		return true
	}
	// Sandbox container privilege escalation, caller trust_remote_code, interactive tmux PTY, & LLM redirect asymmetry surface
	if ((strings.Contains(lower, "securitycontext") || strings.Contains(lower, "security_context") || strings.Contains(lower, "host_config") ||
		strings.Contains(lower, "podspec") || strings.Contains(lower, "cap_add") || strings.Contains(lower, "containerconfig") ||
		strings.Contains(lower, "sandbox_spec") || strings.Contains(lower, "sandbox_config")) &&
		(strings.Contains(lower, "privileged") || strings.Contains(lower, "sys_admin") || strings.Contains(lower, "unconfined") || strings.Contains(lower, "/dev/kvm") || strings.Contains(lower, "maskedpaths"))) ||
		(strings.Contains(lower, "trust_remote_code") && (strings.Contains(lower, "from_pretrained") || strings.Contains(lower, "load_dataset"))) ||
		(strings.Contains(lower, "tmux") && strings.Contains(lower, "send-keys")) ||
		((strings.Contains(lower, "litellm.acompletion") || strings.Contains(lower, "litellm.completion") || strings.Contains(lower, "openai.asyncopenai") || strings.Contains(lower, "openai.openai")) && strings.Contains(lower, "follow_redirects")) ||
		(strings.Contains(lower, "createnamedpipe") || ((strings.Contains(lower, `\\.\pipe\`) || strings.Contains(lower, `\\\\.\\pipe\\`)) && (strings.Contains(lower, "createserver") || strings.Contains(lower, "namedpipeserver") || strings.Contains(lower, "create_named_pipe")))) {
		return true
	}
	// MCP stdio config launcher, pre-confirm deploy/build execution, HTTP tunnel proxy, archive symlink, SQL read-only, & broken SSRF guard surfaces
	if strings.Contains(lower, "stdioserverparameters") || strings.Contains(lower, "stdioclienttransport") || strings.Contains(lower, "stdio_client") ||
		((strings.Contains(lower, "mcp_config") || strings.Contains(lower, "connection_url")) &&
			(strings.Contains(lower, "urlsplit") || strings.Contains(lower, "urlparse") || strings.Contains(lower, "new url("))) ||
		((strings.Contains(lower, "createserver") || strings.Contains(lower, "express()") || strings.Contains(lower, "fastify()")) && strings.Contains(lower, "return true") && strings.Contains(lower, "token")) ||
		(strings.Contains(lower, "confirm") && (strings.Contains(lower, "resolveconfig") || strings.Contains(lower, "loadconfig") || strings.Contains(lower, "loaduserconfig") || strings.Contains(lower, "importconfig") || strings.Contains(lower, "execsync(") || strings.Contains(lower, "execfilesync(") || strings.Contains(lower, "spawnsync(") || strings.Contains(lower, "subprocess.run") || strings.Contains(lower, "subprocess.popen") || strings.Contains(lower, "buildcommand") || strings.Contains(lower, "build_command") || strings.Contains(lower, "runbuild"))) ||
		((strings.Contains(lower, "unquote(") || strings.Contains(lower, "unquote_plus(") || strings.Contains(lower, "decodeuricomponent(") || strings.Contains(lower, "decodeuri(")) &&
			(strings.Contains(lower, "httpx") || strings.Contains(lower, "asgitransport") || strings.Contains(lower, "fetch(") || strings.Contains(lower, "aiohttp") || strings.Contains(lower, "reverseproxy"))) ||
		((strings.Contains(lower, "chmodsync(") || strings.Contains(lower, "promises.chmod(") || strings.Contains(lower, "os.chmod(") || (strings.Contains(lower, "path.relative(") && strings.Contains(lower, "dirname("))) &&
			(strings.Contains(lower, "tar") || strings.Contains(lower, "extract") || strings.Contains(lower, "archive") || strings.Contains(lower, "rootfs") || strings.Contains(lower, "sandbox") || strings.Contains(lower, "workspace") || strings.Contains(lower, "collector") || strings.Contains(lower, "unpack") || strings.Contains(lower, "unzip"))) ||
		((strings.Contains(lower, "readonlyhint") || strings.Contains(lower, "isreadonlyquery") || strings.Contains(lower, "read_only_sql") || strings.Contains(lower, "readonly_sql") || strings.Contains(lower, "validatereadonlysql") || strings.Contains(lower, "read_only_query") || strings.Contains(lower, "execute_read_only") || strings.Contains(lower, "validate_read_only") || strings.Contains(lower, "check_read_only")) &&
			(strings.Contains(lower, "select") || strings.Contains(lower, "insert") || strings.Contains(lower, "delete") || strings.Contains(lower, "drop") || strings.Contains(lower, "update"))) ||
		(strings.Contains(lower, "is_link_local") && (strings.Contains(lower, "allow") || strings.Contains(lower, "private") || strings.Contains(lower, "lan"))) ||
		((strings.Contains(lower, "follow_redirects") || strings.Contains(lower, "allow_redirects")) && strings.Contains(lower, "true")) ||
		strings.Contains(lower, `redirect: "follow"`) || strings.Contains(lower, `redirect: 'follow'`) ||
		((strings.Contains(lower, "download_attachment") || strings.Contains(lower, "download_media") || strings.Contains(lower, "fetch_attachment") || strings.Contains(lower, "fetch_media") || strings.Contains(lower, "download_file_from_url") || strings.Contains(lower, "attachment") || strings.Contains(lower, "media_url") || strings.Contains(lower, "file_url") || strings.Contains(lower, "image_url") || strings.Contains(lower, "avatar_url") || strings.Contains(lower, "voice_url") || strings.Contains(lower, "audio_url") || strings.Contains(lower, "download_url")) &&
			(strings.Contains(lower, "is_authorized") || strings.Contains(lower, "allowed_users") || strings.Contains(lower, "allowed_senders") || strings.Contains(lower, "sender_allowlist") || strings.Contains(lower, "is_allowed_user") || strings.Contains(lower, "check_sender") || strings.Contains(lower, "verify_sender") || strings.Contains(lower, "require_auth") || strings.Contains(lower, "check_permission") || strings.Contains(lower, "verify_signature") || strings.Contains(lower, "verify_webhook"))) ||
		((strings.Contains(lower, `"127.0.0.1"`) || strings.Contains(lower, `'127.0.0.1'`)) && (strings.Contains(lower, "ssrf") || strings.Contains(lower, "blocked") || strings.Contains(lower, "private"))) {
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

// isExampleDirPath skips non-production example/demo directories for container/K8s manifests
// so sample compose/pod templates under `examples/` do not pollute production posture findings.
func isExampleDirPath(rel string) bool {
	norm := "/" + strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(rel, `\`, "/"), "./"))
	return strings.Contains(norm, "/examples/") || strings.Contains(norm, "/example/")
}

// IsTestCodePath skips standard unit-test files, compiled frontend bundles, and fixture directories so
// synthetic test cases or vendored JS bundles are not flagged as production MCP servers.
func IsTestCodePath(rel, nameLower string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(rel))
	if strings.Contains(norm, "/tests/") || strings.Contains(norm, "/__tests__/") ||
		strings.Contains(norm, "/test/") || strings.Contains(norm, "/testing/") ||
		strings.Contains(norm, "/testutil/") || strings.Contains(norm, "/testutils/") ||
		strings.Contains(norm, "/test-utils/") || strings.Contains(norm, "/test-helpers/") ||
		strings.Contains(norm, "/test_helpers/") || strings.Contains(norm, "/fixtures/") ||
		strings.Contains(norm, "/testdata/") ||
		strings.Contains(norm, "/testcase/") || strings.Contains(norm, "/testcases/") ||
		strings.Contains(norm, "/test-servers/") || strings.Contains(norm, "/__mocks__/") ||
		strings.Contains(norm, "/e2e/") || strings.Contains(norm, "/evals/") ||
		strings.Contains(norm, "/examples/") || strings.Contains(norm, "/website/") ||
		strings.Contains(norm, "/cdn/") || strings.Contains(norm, "/swagger-ui/") ||
		strings.Contains(norm, "/_next/static/") || strings.Contains(norm, "/monaco/") ||
		strings.Contains(norm, "/vscode-web/") || strings.Contains(norm, "/meta-inf/resources/") {
		return true
	}
	if strings.Contains(norm, "/src/data/") && (strings.Contains(nameLower, "prompt") || strings.Contains(nameLower, "compliance")) {
		return true
	}
	if strings.HasPrefix(nameLower, "fake-") || strings.HasPrefix(nameLower, "fake_") ||
		strings.Contains(nameLower, "-fake.") || strings.Contains(nameLower, "_fake.") ||
		strings.HasPrefix(nameLower, "mock-") || strings.HasPrefix(nameLower, "mock_") ||
		strings.Contains(nameLower, "-mock.") || strings.Contains(nameLower, "_mock.") ||
		strings.HasPrefix(nameLower, "stub-") || strings.HasPrefix(nameLower, "stub_") ||
		strings.Contains(nameLower, "-stub.") || strings.Contains(nameLower, "_stub.") {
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
		strings.HasSuffix(nameLower, ".min.mjs") ||
		strings.HasSuffix(nameLower, ".min.cjs") ||
		strings.HasSuffix(nameLower, ".bundle.js") ||
		strings.HasSuffix(nameLower, "-bundle.js") ||
		strings.HasPrefix(nameLower, "swagger-ui-") ||
		strings.Contains(nameLower, ".worker.") ||
		nameLower == "loader.js" ||
		strings.Contains(nameLower, "complianceprompts.") ||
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
		var goFSSiblings []siblingCandidate
		goOpenRootPkgs := map[string]bool{}
		repoHasAIOrMCP := false
		repoHasSSRFGuard := false

		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			nameLower := strings.ToLower(d.Name())
			if IsTestCodePath(rel, nameLower) || strings.HasSuffix(nameLower, ".d.ts") {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(nameLower))
			if ext == ".go" {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				// Verify real Go import declarations via stdlib go/parser (ImportsOnly) so
				// string literals or scanner regex definitions never trigger false positives.
				isGoMCP := false
				importsOS := false
				importsOSExec := false
				importsPathFilepath := false
				importsNetHTTP := false
				importsNet := false
				importsGoWebFW := false
				importsGoWS := false
				importsOAuth2 := false
				importsHTTPTest := false
				if f, perr := parser.ParseFile(token.NewFileSet(), path, content, parser.ImportsOnly); perr == nil {
					for _, spec := range f.Imports {
						impPath, err := strconv.Unquote(spec.Path.Value)
						if err != nil {
							continue
						}
						switch impPath {
						case "os":
							importsOS = true
						case "os/exec":
							importsOSExec = true
						case "path/filepath":
							importsPathFilepath = true
						case "net/http":
							importsNetHTTP = true
						case "net/http/httptest":
							importsHTTPTest = true
						case "net", "net/netip":
							importsNet = true
						}
						if strings.Contains(impPath, "golang.org/x/oauth2") {
							importsOAuth2 = true
						}
						if strings.Contains(impPath, "gorilla/websocket") ||
							strings.Contains(impPath, "coder/websocket") ||
							strings.Contains(impPath, "nhooyr.io/websocket") {
							importsGoWS = true
						}
						if strings.HasPrefix(impPath, "github.com/gin-gonic/gin") ||
							strings.HasPrefix(impPath, "github.com/cloudwego/hertz") ||
							strings.HasPrefix(impPath, "github.com/labstack/echo") ||
							strings.HasPrefix(impPath, "github.com/gofiber/fiber") ||
							strings.HasPrefix(impPath, "github.com/go-chi/chi") {
							importsGoWebFW = true
						}
						for _, sdk := range goMCPSDKImports {
							if strings.HasPrefix(impPath, sdk) {
								isGoMCP = true
								break
							}
						}
					}
				}
				isGoOpenRoot := importsOS && strings.Contains(content, "os.OpenRoot(")
				if isGoOpenRoot {
					goOpenRootPkgs[filepath.Clean(filepath.Dir(path))] = true
				}
				if !isGoMCP {
					if importsHTTPTest {
						return nil
					}
					// Collect Go security-surface files strictly gated on real imports so
					// security-analyzer regex files without real runtime imports never self-trigger.
					lowGo := strings.ToLower(content)
					isGoGitSurface := importsOSExec && (strings.Contains(content, "core.hooksPath") ||
						strings.Contains(content, "GIT_CONFIG_NOSYSTEM") ||
						strings.Contains(content, `exec.Command("git"`) ||
						(strings.Contains(content, `exec.CommandContext(`) && strings.Contains(content, `"git"`)))
					isGoArgvUnpack := importsOSExec && strings.Contains(content, "exec.Command") && strings.Contains(content, "append(") && strings.Contains(content, "...)")
					isGoPowerShell := (importsOSExec && (strings.Contains(lowGo, "powershell") || strings.Contains(lowGo, "pwsh") ||
						(strings.Contains(lowGo, `"/c"`) && strings.Contains(lowGo, `"start"`)))) ||
						((strings.Contains(lowGo, "powershell") || strings.Contains(lowGo, "pwsh") || strings.Contains(lowGo, "ps1")) &&
							(strings.Contains(content, "strings.ReplaceAll(") || strings.Contains(content, "strings.Replace(")) &&
							strings.Contains(content, `"'"`) && strings.Contains(content, `"''"`))
					isGoTmux := importsOSExec && strings.Contains(lowGo, "tmux") && strings.Contains(lowGo, "send-keys")
					isGoWSOrCORS := importsGoWS || (importsGoWebFW && (strings.Contains(content, "middleware.CORS(") || strings.Contains(content, "cors.Default(") || strings.Contains(content, "cors.New(")))
					isGoSandboxSpec := (strings.Contains(content, "Privileged:") || strings.Contains(content, "SYS_ADMIN") || strings.Contains(content, "Unconfined") || strings.Contains(content, "/dev/kvm") || strings.Contains(content, "MaskedPaths")) && (strings.Contains(content, "SecurityContext") || strings.Contains(content, "HostConfig") || strings.Contains(content, "PodSpec") || strings.Contains(content, "CapAdd"))
					isGoNamedPipe := (strings.Contains(lowGo, `\\.\pipe\`) || strings.Contains(lowGo, `\\\\.\\pipe\\`)) && (strings.Contains(content, "ListenPipe") || strings.Contains(content, "CreateNamedPipe"))
					isGoProxyWasm := strings.Contains(content, "types.Action") && (strings.Contains(lowGo, "recover") || strings.Contains(content, "url.Parse("))
					isGoFileMgr := importsPathFilepath && strings.Contains(content, "filepath.Rel(") &&
						(strings.Contains(content, "SaveFile(") || strings.Contains(content, "UploadFile(") || strings.Contains(content, "StoreFile("))
					isGoWebAuth := (importsGoWebFW || importsNetHTTP) &&
						(strings.Contains(content, ".POST(") || strings.Contains(content, ".PUT(") || strings.Contains(content, ".PATCH(") ||
							strings.Contains(content, ".DELETE(") || strings.Contains(content, ".GET(") || strings.Contains(content, ".Group(") ||
							strings.Contains(content, ".Post(") || strings.Contains(content, ".Put(") || strings.Contains(content, ".Patch(") ||
							strings.Contains(content, ".Delete(") || strings.Contains(content, ".Get(") || strings.Contains(content, ".Route(") ||
							strings.Contains(content, ".With(") || strings.Contains(content, ".All(") || strings.Contains(content, ".Add(") ||
							strings.Contains(content, ".Method(") || strings.Contains(content, ".MethodFunc(") ||
							strings.Contains(content, ".Handle(") || strings.Contains(content, ".HandleFunc(") ||
							strings.Contains(content, "http.NewServeMux") ||
							strings.Contains(content, "http.ListenAndServe") || strings.Contains(content, "http.Server") ||
							strings.Contains(content, "*gin.Context") || strings.Contains(content, "*app.RequestContext") ||
							strings.Contains(content, "echo.Context") || strings.Contains(content, "*fiber.Ctx") ||
							strings.Contains(content, "http.ResponseWriter"))
					isGoEgress := (importsNetHTTP || importsNet) &&
						(strings.Contains(content, "http.DefaultClient") || strings.Contains(content, "http.Get(") ||
							strings.Contains(content, "http.Post(") || strings.Contains(content, "http.PostForm(") ||
							strings.Contains(content, "http.Head(") || strings.Contains(content, "net.Dialer") ||
							strings.Contains(content, "DialContext") || strings.Contains(content, "CheckRedirect") ||
							strings.Contains(content, "IsPrivate(") || strings.Contains(content, "IsLinkLocalUnicast(") ||
							(strings.Contains(content, "169.254.169.254") && (strings.Contains(content, "net.ParseIP") || strings.Contains(content, "net.Dialer") || strings.Contains(content, "http.Client"))) ||
							(strings.Contains(content, "http.Client") && (strings.Contains(content, "http.NewRequest") || strings.Contains(content, ".Do(") || strings.Contains(content, ".Get(") || strings.Contains(content, ".Post(") || strings.Contains(content, "Timeout:"))))
					isGoProxyUnescape := importsNetHTTP && strings.Contains(content, "PathUnescape(")
					isGoSQLReadOnly := (strings.Contains(lowGo, "readonlyhint") || strings.Contains(lowGo, "isreadonlyquery") ||
						strings.Contains(lowGo, "read_only_sql") || strings.Contains(lowGo, "readonly_sql") ||
						strings.Contains(lowGo, "validatereadonlysql") || strings.Contains(lowGo, "read_only_query") ||
						strings.Contains(lowGo, "execute_read_only")) &&
						(strings.Contains(lowGo, "select|") || strings.Contains(lowGo, "insert|") || strings.Contains(lowGo, "delete|") || strings.Contains(lowGo, "drop|"))
					isGoLinkLocalSSRF := (importsNetHTTP || importsNet || strings.Contains(content, `"net/url"`)) &&
						((strings.Contains(content, "IsLinkLocalUnicast") && (strings.Contains(lowGo, "allow") || strings.Contains(lowGo, "private"))) ||
							(strings.Contains(content, `"127.0.0.1"`) && (strings.Contains(lowGo, "ssrf") || strings.Contains(lowGo, "blocked") || strings.Contains(lowGo, "private"))))
					isGoOAuth2OrRT := (importsOAuth2 && (strings.Contains(content, "JWTConfigFromJSON") || strings.Contains(content, "CredentialsFromJSON"))) ||
						(importsNetHTTP && strings.Contains(content, "RoundTrip(") && (strings.Contains(lowGo, "authorization") || strings.Contains(lowGo, "x-api-key") || strings.Contains(lowGo, "api-key") || strings.Contains(content, "SetBasicAuth")))
					isGoLoopbackProxyOrHop := importsNetHTTP && (strings.Contains(lowGo, "isloopback") || strings.Contains(lowGo, "x-forwarded-for") || strings.Contains(content, "NewSingleHostReverseProxy") || strings.Contains(lowGo, "isforeignloopbackrequest"))
					if !isGoGitSurface && !isGoArgvUnpack && !isGoPowerShell && !isGoTmux && !isGoWSOrCORS && !isGoSandboxSpec && !isGoNamedPipe && !isGoProxyWasm && !isGoFileMgr && !isGoWebAuth && !isGoEgress && !isGoOpenRoot && !isGoProxyUnescape && !isGoSQLReadOnly && !isGoLinkLocalSSRF && !isGoOAuth2OrRT && !isGoLoopbackProxyOrHop {
						if importsOS && (strings.Contains(content, "os.ReadFile(") || strings.Contains(content, "os.WriteFile(") ||
							strings.Contains(content, "os.OpenFile(") || strings.Contains(content, "os.Rename(") ||
							strings.Contains(content, "os.Remove(") || strings.Contains(content, "os.RemoveAll(") || strings.Contains(content, "os.Chmod(")) {
							goFSSiblings = append(goFSSiblings, siblingCandidate{
								path: path, rel: rel, ext: ext, content: content, hash: hash, lower: lowGo,
							})
						}
						return nil
					}
				}
				capSet := map[model.Capability]bool{}
				fw := "go-mcp-sdk"
				if isGoMCP {
					if strings.Contains(content, `"os/exec"`) || strings.Contains(content, "exec.Command") {
						capSet[model.CapCodeExec] = true
					}
					if strings.Contains(content, "http.Post(") || strings.Contains(content, "http.DefaultClient.Do") || strings.Contains(content, "net.Dial(") {
						capSet[model.CapExfiltration] = true
					}
					if strings.Contains(content, "os.Environ()") || strings.Contains(content, ".ssh/") || strings.Contains(content, `".env"`) {
						capSet[model.CapPrivateData] = true
					}
				} else {
					fw = "go-agent-surface"
				}
				meta := map[string]any{"lang": "go", "framework": fw, "repo_root": repo}
				if isGoMCP && (strings.Contains(content, "handoff") || strings.Contains(content, "tasks/send")) {
					meta["delegates"] = true
				}
				if isGoMCP {
					repoHasAIOrMCP = true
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
				isRustMCP := strings.Contains(lowerRS, "rmcp") || strings.Contains(lowerRS, "mcp_server") || (strings.Contains(lowerRS, "#[tool(") && strings.Contains(lowerRS, "mcp"))
				isRustBridgeSurface := strings.Contains(lowerRS, "tokio_tungstenite") ||
					strings.Contains(lowerRS, "accept_async") ||
					strings.Contains(lowerRS, "accept_hdr_async") ||
					strings.Contains(lowerRS, "websocketupgrade") ||
					strings.Contains(lowerRS, "ws::websocket") ||
					strings.Contains(lowerRS, "localauthmode") ||
					strings.Contains(lowerRS, "authmode") ||
					strings.Contains(lowerRS, "allow_unauthenticated") ||
					((strings.Contains(lowerRS, "powershell") || strings.Contains(lowerRS, "pwsh") || strings.Contains(lowerRS, "ps1")) && (strings.Contains(lowerRS, "command::new") || strings.Contains(lowerRS, "quotestate") || strings.Contains(lowerRS, ".replace("))) ||
					(strings.Contains(lowerRS, "command::new") && strings.Contains(lowerRS, `"/c"`) && strings.Contains(lowerRS, `"start"`)) ||
					(strings.Contains(lowerRS, "tmux") && strings.Contains(lowerRS, "send-keys")) ||
					(strings.Contains(lowerRS, "fetch_file_url") || strings.Contains(lowerRS, "load_file_url") || strings.Contains(lowerRS, "read_file_url") || strings.Contains(lowerRS, "allow_file_access")) ||
					(strings.Contains(lowerRS, `\\.\pipe\`) || strings.Contains(lowerRS, `\\\\.\\pipe\\`)) ||
					(strings.Contains(lowerRS, `"/admin`) && (strings.Contains(lowerRS, "127.0.0.1") || strings.Contains(lowerRS, "localhost") || strings.Contains(lowerRS, "axum") || strings.Contains(lowerRS, "actix"))) ||
					(strings.Contains(lowerRS, "command::new") && (strings.Contains(lowerRS, "firefox") || strings.Contains(lowerRS, "chromium") || strings.Contains(lowerRS, "chrome") || strings.Contains(lowerRS, "relaunch"))) ||
					strings.Contains(lowerRS, "blocked_protocols") ||
					strings.Contains(lowerRS, "blocked_schemes") ||
					strings.Contains(lowerRS, "forbidden_protocols") ||
					strings.Contains(lowerRS, "forbidden_schemes") ||
					strings.Contains(lowerRS, "disallowed_protocols") ||
					strings.Contains(lowerRS, "disallowed_schemes") ||
					strings.Contains(lowerRS, "denied_protocols") ||
					strings.Contains(lowerRS, "denied_schemes") ||
					strings.Contains(lowerRS, "unsafe_protocols") ||
					strings.Contains(lowerRS, "unsafe_schemes") ||
					strings.Contains(lowerRS, "bidi_send") ||
					strings.Contains(lowerRS, "cdp_send") ||
					strings.Contains(lowerRS, "send_cdp_command") ||
					strings.Contains(lowerRS, "send_bidi_command") ||
					strings.Contains(lowerRS, "forward_bidi") ||
					strings.Contains(lowerRS, "forward_cdp") ||
					strings.Contains(lowerRS, "browser_bridge") ||
					strings.Contains(lowerRS, "browsingcontext") ||
					strings.Contains(lowerRS, "is_foreign_loopback_request") ||
					((strings.Contains(lowerRS, "axum") || strings.Contains(lowerRS, "actix") || strings.Contains(lowerRS, "tcplistener::bind")) &&
						(strings.Contains(lowerRS, "bearer_auth") || strings.Contains(lowerRS, "x-api-key") || strings.Contains(lowerRS, `"authorization"`))) ||
					((strings.Contains(lowerRS, "cdp") || strings.Contains(lowerRS, "bidi") || strings.Contains(lowerRS, "chromium") || strings.Contains(lowerRS, "firefox")) && strings.Contains(lowerRS, "javascript:"))
				if !isRustMCP && !isRustBridgeSurface {
					return nil
				}
				capSet := map[model.Capability]bool{}
				fw := "rust-local-bridge"
				if isRustMCP {
					fw = "rmcp"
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
					Metadata:     map[string]any{"lang": "rust", "framework": fw, "repo_root": repo},
				})
				return nil
			}
			if ext == ".java" || ext == ".kt" {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				isJavaAI := strings.Contains(content, "org.springframework.ai") || strings.Contains(content, "io.modelcontextprotocol")
				isJavaSecSurface := strings.Contains(content, "NashornScriptEngineFactory") ||
					strings.Contains(content, "ScriptEngineManager") ||
					strings.Contains(content, "Context.newBuilder") ||
					strings.Contains(content, "WebMvcConfigurer") ||
					strings.Contains(content, "SecurityFilterChain") ||
					strings.Contains(content, "@EnableWebSecurity") ||
					strings.Contains(content, "WebSecurityConfigurerAdapter") ||
					strings.Contains(content, "@RestController") ||
					((strings.Contains(content, "transferTo(") || strings.Contains(content, "Files.write(")) &&
						(strings.Contains(content, "MultipartFile") || strings.Contains(content, "saveFile") || strings.Contains(content, "uploadFile")))
				if !isJavaAI && !isJavaSecSurface {
					return nil
				}
				langName := "java"
				if ext == ".kt" {
					langName = "kotlin"
				}
				capSet := map[model.Capability]bool{}
				if isJavaAI {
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
			matchedAgentFramework := false
			for _, imp := range agentFrameworkImports {
				if strings.Contains(lower, imp) {
					matchedAgentFramework = true
					repoHasAIOrMCP = true
					break
				}
			}
			isWXTManifest := strings.HasPrefix(nameLower, "wxt.config.") && strings.Contains(lower, "manifest") && (strings.Contains(lower, "permissions") || strings.Contains(lower, "host_permissions"))
			isAgentCode := matchedAgentFramework || hasSecuritySurfaceHint(lower) || isWXTManifest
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
			if matchedAgentFramework {
				isToolClassDef := strings.Contains(lower, "class shelltool") || strings.Contains(lower, "class pythonrepltool")
				if (!isToolClassDef && (strings.Contains(lower, "pythonrepl") || strings.Contains(lower, "shelltool"))) ||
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
			}

			if isWXTManifest {
				if strings.Contains(lower, `"debugger"`) || strings.Contains(lower, `'debugger'`) || strings.Contains(lower, "<all_urls>") {
					capSet[model.CapUntrustedInput] = true
				}
				if strings.Contains(lower, `"cookies"`) || strings.Contains(lower, `'cookies'`) || strings.Contains(lower, `"storage"`) || strings.Contains(lower, `'storage'`) {
					capSet[model.CapPrivateData] = true
				}
			}

			meta := map[string]any{"lang": strings.TrimPrefix(ext, "."), "repo_root": repo}
			if isWXTManifest {
				meta["framework"] = "wxt-extension"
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
				Metadata:     meta,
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
		if len(goOpenRootPkgs) > 0 {
			for _, sib := range goFSSiblings {
				if goOpenRootPkgs[filepath.Clean(filepath.Dir(sib.path))] {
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
						Metadata:   map[string]any{"lang": "go", "framework": "go-agent-surface", "repo_root": repo, "sibling_guard_scope": true},
					})
				}
			}
		}
		assets = append(assets, repoAssets...)
	}
	return assets, nil
}
