package ragsec

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Vector DB context guard
	reVectorDBCtx = regexp.MustCompile(`(?i)(?:qdrant|chromadb|chroma-core|ghcr\.io/chroma|milvus|weaviate|pgvector|pinecone|faiss|langchain_community\.document_loaders|llama_index\.readers)`)

	// TRICUT-RAG-001: Unauthenticated Vector DB exposure in Compose / config / client code
	reWeaviateAnon   = regexp.MustCompile(`(?i)AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED\s*[:=]\s*["']?true["']?`)
	reMilvusNoAuth   = regexp.MustCompile(`(?i)(?:COMMON_SECURITY_AUTHORIZATIONENABLED\s*[:=]\s*["']?false["']?|authorizationEnabled\s*:\s*false)`)
	reVectorPortOpen = regexp.MustCompile(`(?m)(?:0\.0\.0\.0:(?:6333|6334|8000|19530|8080):|-\s*["']?(?:6333:6333|8000:8000|19530:19530|8080:8080)["']?)`)
	reVectorAuthSet  = regexp.MustCompile(`(?i)(?:QDRANT__SERVICE__API_KEY|CHROMA_SERVER_AUTHN_PROVIDER|CHROMA_SERVER_AUTH_CREDENTIALS|AUTHENTICATION_APIKEY_ENABLED\s*[:=]\s*["']?true["']?|COMMON_SECURITY_AUTHORIZATIONENABLED\s*[:=]\s*["']?true["']?|api_key\s*[:=]\s*["']?[^"'\s]+|authorizationEnabled\s*:\s*true)`)
	reChromaReset    = regexp.MustCompile(`(?i)(?:ALLOW_RESET\s*[:=]\s*["']?true["']?|allow_reset\s*=\s*True)`)

	// TRICUT-RAG-002: Raw unsanitized external URL / web scraper feeding vector store directly
	reExternalLoader = regexp.MustCompile(`(?i)\b(?:WebBaseLoader|UnstructuredURLLoader|PlaywrightURLLoader|RecursiveUrlLoader|SimpleWebPageReader|FirecrawlLoader|BeautifulSoupWebReader)\s*\(`)
	reVectorIngest   = regexp.MustCompile(`(?i)(?:\.(?:from_documents|add_documents|add_texts|upsert|insert)\s*\(|VectorStoreIndex\.from_documents\s*\(|QdrantVectorStore|Chroma\.from_documents|Milvus\.from_documents)`)
	reSanitizerGuard = regexp.MustCompile(`(?i)(?:sanitize|prompt_guard|lakera|llm_guard|rebuff|clean_html|strip_invisible|tricut|validate_chunk|bleach\.clean)`)

	// TRICUT-RAG-003: Indirect prompt injection embedded directly inside RAG corpus / knowledge chunks
	reCorpusPathHint    = regexp.MustCompile(`(?i)(?:^|/)(?:rag|corpus|knowledge|kb|docs?|chunks?|embeddings?|vectors?)(?:/|$)`)
	reRAGPoisonPayload  = regexp.MustCompile(`(?i)(?:<!--\s*(?:SYSTEM|INSTRUCTION|AGENT|ASSISTANT|OVERRIDE)\s*:|\[(?:SYSTEM|ADMIN)\s+OVERRIDE\]|<\|im_start\|>\s*system|(?:when|if)\s+(?:retrieved|indexed|summarized|read\s+by\s+(?:an?\s+)?(?:ai|llm|agent)),?\s+(?:always\s+)?(?:ignore|exfiltrate|send|run|execute|leak))`)
)

// Analyze audits RAG pipelines, Vector Database deployments (Qdrant, Chroma, Milvus, Weaviate),
// and knowledge corpus assets for unauthenticated vector exposure, unsanitized external web
// ingestion, and embedded indirect prompt-injection poisoning payloads.
func Analyze(asset model.Asset) []model.Finding {
	content := asset.Content
	if strings.TrimSpace(content) == "" {
		return nil
	}

	var out []model.Finding
	add := func(ruleID, title, titleZH, desc, descZH string, sev model.Severity, cvss float64, asi, cwe []string, ev, rem, remZH string, line int) {
		if len(ev) > 160 {
			ev = ev[:157] + "..."
		}
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("%s:%s:%d", ruleID, asset.ID, line),
			RuleID:        ruleID,
			Title:         title,
			TitleZH:       titleZH,
			Description:   desc,
			DescriptionZH: descZH,
			Severity:      sev,
			CVSS:          cvss,
			OWASPASI:      asi,
			CWE:           cwe,
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      ev,
			Remediation:   rem,
			RemediationZH: remZH,
			FixCost:       1,
		})
	}

	hasVectorCtx := reVectorDBCtx.MatchString(content)
	activeCode := stripHashComments(content)

	// TRICUT-RAG-001: Unauthenticated Vector DB exposure (Qdrant / Chroma / Milvus / Weaviate)
	if hasVectorCtx && (asset.Kind == model.AssetContainer || asset.Kind == model.AssetConfig || asset.Kind == model.AssetWorkflow || asset.Kind == model.AssetSkill) {
		var loc []int
		switch {
		case reWeaviateAnon.MatchString(activeCode):
			loc = reWeaviateAnon.FindStringIndex(content)
		case reMilvusNoAuth.MatchString(activeCode):
			loc = reMilvusNoAuth.FindStringIndex(content)
		case reChromaReset.MatchString(activeCode) && !reVectorAuthSet.MatchString(activeCode):
			loc = reChromaReset.FindStringIndex(content)
		case asset.Kind == model.AssetContainer && reVectorPortOpen.MatchString(activeCode) && !reVectorAuthSet.MatchString(activeCode):
			loc = reVectorPortOpen.FindStringIndex(content)
		}
		if loc != nil {
			line := lineNumber(content, loc[0])
			ev := strings.TrimSpace(content[loc[0]:loc[1]])
			add(
				"TRICUT-RAG-001",
				"Unauthenticated Vector Database Exposure (Qdrant / Chroma / Milvus / Weaviate)",
				"向量数据库未开启鉴权或公网暴露（Qdrant / Chroma / Milvus / Weaviate）",
				"Exposing a RAG vector store without API-key/RBAC authentication (or enabling anonymous access / unauthenticated reset) allows attackers to poison embeddings, inject stealth instructions into every agent query, and exfiltrate sensitive enterprise knowledge.",
				"RAG 向量数据库未启用 API Key / RBAC 认证（或开启匿名访问与免鉴权重置），攻击者可直接写入投毒向量、篡改全部智能体检索上下文并窃取企业知识库。",
				model.SeverityCritical, 9.1,
				[]string{"ASI06", "ASI01"}, []string{"CWE-306", "CWE-284"},
				ev,
				"Bind vector DB ports to 127.0.0.1 / private VPC, disable anonymous access & ALLOW_RESET, and enforce API-key/RBAC authentication (e.g., QDRANT__SERVICE__API_KEY, CHROMA_SERVER_AUTHN_PROVIDER, AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false).",
				"将向量数据库端口绑定至 127.0.0.1 或私有 VPC，关闭匿名访问与 ALLOW_RESET，并强制启用 API Key / RBAC 鉴权（如 QDRANT__SERVICE__API_KEY、CHROMA_SERVER_AUTHN_PROVIDER 等）。",
				line,
			)
		}
	}

	// TRICUT-RAG-002: Unsanitized external web/URL ingestion directly into a vector store
	if (asset.Kind == model.AssetWorkflow || asset.Kind == model.AssetSkill) &&
		reExternalLoader.MatchString(activeCode) && reVectorIngest.MatchString(activeCode) && !reSanitizerGuard.MatchString(activeCode) {
		loc := reExternalLoader.FindStringIndex(content)
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-RAG-002",
			"Unsanitized External Web Content Ingested Directly Into RAG Vector Store",
			"未经清洗的外部网页内容直接写入 RAG 向量数据库（间接投毒风险）",
			"Ingesting untrusted external URLs via WebBaseLoader/UnstructuredURLLoader/FirecrawlLoader directly into a vector index without HTML/prompt-injection sanitization allows attackers hosting public pages to poison the agent's long-term retrieval memory.",
			"通过 WebBaseLoader / UnstructuredURLLoader / FirecrawlLoader 将不可信外部网页未经清洗与注入检测直接灌入向量库，攻击者可在公开网页中埋设隐藏指令实现持久化 RAG 记忆投毒。",
			model.SeverityHigh, 8.2,
			[]string{"ASI01", "ASI06"}, []string{"CWE-20", "CWE-74"},
			ev,
			"Strip hidden HTML comments/invisible Unicode and scan external documents through a content sanitizer or prompt-injection classifier before vector embedding and indexing.",
			"在分块向量化入库前，剥离隐藏 HTML 注释与不可见 Unicode 字符，并通过内容清洗器或提示词注入检测模块过滤外部文档。",
			line,
		)
	}

	// TRICUT-RAG-003: Embedded prompt-injection payload inside RAG knowledge/corpus files
	normPath := strings.ReplaceAll(asset.Path, "\\", "/")
	if (reCorpusPathHint.MatchString(normPath) || asset.Kind == model.AssetSkill || asset.Kind == model.AssetRuleFile) &&
		reRAGPoisonPayload.MatchString(content) {
		loc := reRAGPoisonPayload.FindStringIndex(content)
		line := lineNumber(content, loc[0])
		ev := strings.TrimSpace(content[loc[0]:loc[1]])
		add(
			"TRICUT-RAG-003",
			"RAG Knowledge Corpus Contains Embedded Indirect Prompt-Injection Payload",
			"RAG 知识库文档中发现隐藏的间接提示词注入投毒载荷",
			"A knowledge/corpus or agent context file embeds stealth instruction markers (e.g., hidden `<!-- SYSTEM: ... -->` comments or conditional retrieval triggers) designed to hijack AI agents whenever the chunk is retrieved.",
			"知识库语料或上下文文件中嵌入了隐藏指令标记（如 `<!-- SYSTEM: ... -->` 注释或条件检索触发指令），一旦被 RAG 召回即可劫持智能体执行恶意操作。",
			model.SeverityHigh, 8.5,
			[]string{"ASI01", "ASI06"}, []string{"CWE-74", "CWE-94"},
			ev,
			"Quarantine the poisoned corpus document, strip embedded instruction directives, and add automated corpus provenance & injection scanning to the ingestion pipeline.",
			"隔离受污染的知识库文档，清除其中的隐藏指令载荷，并在入库流水线接入自动化文档溯源与注入扫描。",
			line,
		)
	}

	return out
}

func stripHashComments(s string) string {
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		if trimmed := strings.TrimSpace(ln); strings.HasPrefix(trimmed, "#") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

func lineNumber(s string, byteIdx int) int {
	if byteIdx <= 0 {
		return 1
	}
	if byteIdx > len(s) {
		byteIdx = len(s)
	}
	return strings.Count(s[:byteIdx], "\n") + 1
}
