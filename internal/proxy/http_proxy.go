package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/netutil"
)

// NewHTTPHandler creates a transparent Zero-Trust reverse proxy handler for Streamable HTTP MCP servers.
// It inspects JSON-RPC POST requests (tools/call) before forwarding upstream and sanitizes
// poisoned tools/list JSON responses before returning them to the AI agent client.
func NewHTTPHandler(engine *PolicyEngine, upstreamRaw string) (http.Handler, error) {
	upstream, err := url.Parse(strings.TrimSpace(upstreamRaw))
	if err != nil || upstream.Scheme == "" || upstream.Host == "" {
		return nil, fmt.Errorf("invalid upstream MCP URL %q", upstreamRaw)
	}
	client := netutil.NewStreamingHTTPClient(30 * time.Second)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ruleID, reason := ValidateDNSRebinding(r); ruleID != "" {
			engine.log(AuditEvent{
				Direction: "client->server",
				Method:    "http/origin",
				Tool:      "mcp-http-proxy",
				Action:    "block",
				RuleID:    ruleID,
				Reason:    reason,
			})
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Tricut-Action", "blocked")
			w.WriteHeader(http.StatusForbidden)
			writeJSONRPCError(w, -32043, fmt.Sprintf("[Tricut %s] %s", ruleID, reason))
			return
		}
		const maxReqBytes = 4 * 1024 * 1024
		var reqBody []byte
		if r.Body != nil {
			var err error
			reqBody, err = io.ReadAll(io.LimitReader(r.Body, maxReqBytes+1))
			_ = r.Body.Close()
			if err != nil {
				http.Error(w, "failed reading request body", http.StatusBadRequest)
				return
			}
			if len(reqBody) > maxReqBytes {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Tricut-Action", "blocked")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				writeJSONRPCError(w, -32042, "[Tricut TRICUT-RT-012] request payload exceeds 4 MiB inspection limit")
				return
			}
		}

		if engine.cfg.AllowInBandIntentUpdate {
			if intentHdr := strings.TrimSpace(r.Header.Get("X-Tricut-Intent")); intentHdr != "" {
				engine.SetUserIntent(intentHdr)
			}
		}
		// Inspect client->server JSON-RPC payloads before touching upstream.
		if len(bytes.TrimSpace(reqBody)) > 0 {
			forward, blockResp := engine.InspectClientMessage(reqBody)
			if !forward {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Tricut-Action", "blocked")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(blockResp)
				return
			}
		}

		targetURL := *upstream
		if r.URL.Path != "" && r.URL.Path != "/" {
			targetURL.Path = singleJoiningSlash(upstream.Path, r.URL.Path)
		}
		targetURL.RawQuery = r.URL.RawQuery

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
		if err != nil {
			http.Error(w, "upstream request build failed", http.StatusBadGateway)
			return
		}
		for k, vals := range r.Header {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Accept-Encoding") || strings.EqualFold(k, "X-Tricut-Intent") {
				continue
			}
			for _, v := range vals {
				upReq.Header.Add(k, v)
			}
		}

		// Zero-Secret Credential Broker: inject real credentials strictly at outbound boundary for allowlisted hosts.
		if engine.cfg.SecretBroker != nil {
			newBody, _, rid, rsn := engine.cfg.SecretBroker.InjectHTTPRequest(targetURL.String(), upReq.Header, reqBody)
			if rid != "" {
				engine.mu.Lock()
				engine.stats.BlockedRequests++
				engine.mu.Unlock()
				engine.log(AuditEvent{
					Direction: "client->server",
					Method:    "http/broker",
					Tool:      "secret-broker",
					Action:    "block",
					RuleID:    rid,
					Reason:    rsn,
				})
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Tricut-Action", "blocked")
				w.WriteHeader(http.StatusForbidden)
				writeJSONRPCError(w, -32044, fmt.Sprintf("[Tricut %s] %s", rid, rsn))
				return
			}
			if !bytes.Equal(newBody, reqBody) {
				upReq.Body = io.NopCloser(bytes.NewReader(newBody))
				upReq.ContentLength = int64(len(newBody))
			}
		}

		upResp, err := client.Do(upReq)
		if err != nil {
			http.Error(w, "upstream MCP unreachable: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer upResp.Body.Close()

		ct := strings.ToLower(upResp.Header.Get("Content-Type"))
		copyRespHeaders := func() {
			for k, vals := range upResp.Header {
				if strings.EqualFold(k, "Content-Length") {
					continue
				}
				for _, v := range vals {
					if engine.cfg.SecretBroker != nil {
						scrubbed, _ := engine.cfg.SecretBroker.ScrubResponse([]byte(v))
						v = string(scrubbed)
					}
					w.Header().Add(k, v)
				}
			}
		}

		// Stream text/event-stream (SSE) incrementally so long-lived MCP streams never stall or time out.
		if strings.Contains(ct, "text/event-stream") {
			copyRespHeaders()
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(upResp.StatusCode)
			streamSSEPayload(engine, upResp.Body, w)
			return
		}

		const maxRespBytes = 8 * 1024 * 1024
		respBody, err := io.ReadAll(io.LimitReader(upResp.Body, maxRespBytes+1))
		if err != nil {
			http.Error(w, "upstream read failed", http.StatusBadGateway)
			return
		}
		if len(respBody) > maxRespBytes && engine.cfg.Mode != ModeAudit {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Tricut-Action", "blocked")
			w.WriteHeader(http.StatusBadGateway)
			writeJSONRPCError(w, -32042, "[Tricut TRICUT-RT-012] upstream response exceeds 8 MiB inspection limit")
			return
		}

		if engine.cfg.SecretBroker != nil {
			respBody, _ = engine.cfg.SecretBroker.ScrubResponse(respBody)
		}
		trimmedResp := bytes.TrimSpace(bytes.TrimPrefix(respBody, []byte{0xEF, 0xBB, 0xBF}))
		if strings.Contains(ct, "application/json") || bytes.HasPrefix(trimmedResp, []byte("{")) || bytes.HasPrefix(trimmedResp, []byte("[")) {
			respBody = engine.InspectServerMessage(respBody)
		}

		copyRespHeaders()
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(respBody)
	}), nil
}

// ServeHTTP listens on listenAddr (e.g. 127.0.0.1:9090) and proxies HTTP/SSE MCP traffic to upstreamURL.
func writeJSONRPCError(w http.ResponseWriter, code int, message string) {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
	_, _ = w.Write(b)
}

func ServeHTTP(ctx context.Context, cfg Config, listenAddr, upstreamURL string) error {
	engine := NewPolicyEngine(cfg)
	h, err := NewHTTPHandler(engine, upstreamURL)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	fmt.Printf("Tricut Zero-Trust HTTP MCP Proxy listening on http://%s -> %s (policy=%s)\n", listenAddr, upstreamURL, engine.cfg.Mode)
	err = srv.ListenAndServe()
	st := engine.Stats()
	fmt.Printf("[tricut proxy summary] requests=%d blocked=%d taint_blocks=%d sanitized=%d redacted=%d audited=%d\n",
		st.TotalRequests, st.BlockedRequests, st.TaintBlocks, st.SanitizedTools, st.RedactedResponses, st.AuditedViolations)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// streamSSEPayload incrementally inspects and flushes W3C Server-Sent Events from upstream MCP
// Streamable HTTP servers so long-lived event streams deliver chunks immediately with full
// SecretBroker scrubbing and PolicyEngine server-message inspection.
func streamSSEPayload(engine *PolicyEngine, src io.Reader, w http.ResponseWriter) {
	flusher, _ := w.(http.Flusher)
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var dataBuf []string

	flushEvent := func() {
		if len(dataBuf) == 0 {
			return
		}
		rawLines := append([]string(nil), dataBuf...)
		joined := strings.TrimSpace(strings.Join(dataBuf, "\n"))
		dataBuf = dataBuf[:0]
		if engine.cfg.SecretBroker != nil {
			scrubbed, _ := engine.cfg.SecretBroker.ScrubResponse([]byte(joined))
			joined = string(scrubbed)
		}
		trimmed := strings.TrimPrefix(joined, "\xef\xbb\xbf")
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			sanitized := engine.InspectServerMessage([]byte(trimmed))
			_, _ = io.WriteString(w, "data: "+string(sanitized)+"\n")
		} else {
			for _, dl := range rawLines {
				if engine.cfg.SecretBroker != nil {
					sb, _ := engine.cfg.SecretBroker.ScrubResponse([]byte(dl))
					dl = string(sb)
				}
				_, _ = io.WriteString(w, "data: "+dl+"\n")
			}
		}
		if flusher != nil {
			flusher.Flush()
		}
	}

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
			dataBuf = append(dataBuf, val)
			continue
		}
		flushEvent()
		if engine.cfg.SecretBroker != nil && line != "" {
			sb, _ := engine.cfg.SecretBroker.ScrubResponse([]byte(line))
			line = string(sb)
		}
		_, _ = io.WriteString(w, line+"\n")
		if flusher != nil {
			flusher.Flush()
		}
	}
	flushEvent()
}

// inspectSSEPayload parses W3C Server-Sent Events (handling CRLF/LF, multi-line `data:` event
// aggregation, JSON-RPC objects `{...}`, and JSON-RPC batch arrays `[...]`) so Streamable HTTP
// MCP responses are inspected with full parity to direct JSON responses.
func inspectSSEPayload(engine *PolicyEngine, raw []byte) []byte {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))
	var dataBuf []string

	flushData := func() {
		if len(dataBuf) == 0 {
			return
		}
		rawLines := append([]string(nil), dataBuf...)
		joined := strings.TrimSpace(strings.Join(dataBuf, "\n"))
		dataBuf = dataBuf[:0]
		if strings.HasPrefix(joined, "{") || strings.HasPrefix(joined, "[") {
			sanitized := engine.InspectServerMessage([]byte(joined))
			out = append(out, "data: "+string(sanitized))
			return
		}
		for _, dl := range rawLines {
			out = append(out, "data: "+dl)
		}
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataBuf = append(dataBuf, val)
			continue
		}
		flushData()
		out = append(out, line)
	}
	flushData()
	return []byte(strings.Join(out, "\n"))
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}
