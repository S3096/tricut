package llmproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/S3096/tricut/internal/proxy"
)

// StreamScrubSSE copies an upstream text/event-stream LLM completion response line-by-line
// while performing in-flight DLP secret/PII redaction and EchoLeak Markdown image sanitization
// on every JSON `data:` chunk before flushing immediately to the downstream client.
func (e *Engine) StreamScrubSSE(w http.ResponseWriter, body io.Reader) int {
	flusher, _ := w.(http.Flusher)
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	scrubbedChunks := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload != "" && payload != "[DONE]" && strings.HasPrefix(payload, "{") {
				var obj any
				if err := json.Unmarshal([]byte(payload), &obj); err == nil {
					redacted, labels, inv := proxy.RedactResponseValue(obj)
					if len(labels) > 0 || inv > 0 {
						if e.cfg.Mode == proxy.ModeAudit {
							e.recordAudit("llm->agent", "llm/stream", "sse-dlp", "audit", "TRICUT-LLM-RT-004",
								fmt.Sprintf("observed streaming SSE response leak in audit mode [%s]", strings.Join(labels, ", ")))
						} else if b, merr := json.Marshal(redacted); merr == nil {
							line = "data: " + string(b)
							scrubbedChunks++
							e.mu.Lock()
							e.stats.RedactedPrompts++
							e.mu.Unlock()
							e.recordAudit("llm->agent", "llm/stream", "sse-dlp", "redact", "TRICUT-LLM-RT-004",
								fmt.Sprintf("scrubbed streaming SSE response chunk [%s]", strings.Join(labels, ", ")))
						}
					}
				}
			}
		}
		_, _ = io.WriteString(w, line+"\n")
		if flusher != nil {
			flusher.Flush()
		}
	}
	return scrubbedChunks
}
