package proxy

import (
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
	client := netutil.NewHTTPClient(30 * time.Second)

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
		var reqBody []byte
		if r.Body != nil {
			var err error
			reqBody, err = io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
			_ = r.Body.Close()
			if err != nil {
				http.Error(w, "failed reading request body", http.StatusBadRequest)
				return
			}
		}

		if intentHdr := strings.TrimSpace(r.Header.Get("X-Tricut-Intent")); intentHdr != "" {
			engine.SetUserIntent(intentHdr)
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

		respBody, err := io.ReadAll(io.LimitReader(upResp.Body, 8*1024*1024))
		if err != nil {
			http.Error(w, "upstream read failed", http.StatusBadGateway)
			return
		}

		if engine.cfg.SecretBroker != nil {
			respBody, _ = engine.cfg.SecretBroker.ScrubResponse(respBody)
		}
		ct := strings.ToLower(upResp.Header.Get("Content-Type"))
		trimmedResp := bytes.TrimSpace(respBody)
		if strings.Contains(ct, "application/json") || bytes.HasPrefix(trimmedResp, []byte("{")) || bytes.HasPrefix(trimmedResp, []byte("[")) {
			respBody = engine.InspectServerMessage(respBody)
		} else if strings.Contains(ct, "text/event-stream") {
			respBody = inspectSSEPayload(engine, respBody)
		}

		for k, vals := range upResp.Header {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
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

func inspectSSEPayload(engine *PolicyEngine, raw []byte) []byte {
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				sanitized := engine.InspectServerMessage([]byte(payload))
				lines[i] = "data: " + string(sanitized)
			}
		}
	}
	return []byte(strings.Join(lines, "\n"))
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
