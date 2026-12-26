package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/netutil"
)

var (
	defaultWebhookClientOnce sync.Once
	defaultWebhookClient     *http.Client
)

func sharedWebhookClient() *http.Client {
	defaultWebhookClientOnce.Do(func() {
		defaultWebhookClient = netutil.NewHTTPClient(10 * time.Second)
		defaultWebhookClient.Timeout = 0 // per-request context enforces exact timeout
	})
	return defaultWebhookClient
}

// WebhookFormat controls the payload schema dispatched to external SOC / enterprise IM webhooks.
type WebhookFormat string

const (
	WebhookAuto     WebhookFormat = "auto"
	WebhookFeishu   WebhookFormat = "feishu"
	WebhookDingTalk WebhookFormat = "dingtalk"
	WebhookWeCom    WebhookFormat = "wecom"
	WebhookSlack    WebhookFormat = "slack"
	WebhookGeneric  WebhookFormat = "generic"
)

// WebhookConfig configures real-time enterprise alerting for Tricut Runtime Shield & PreToolUse hooks.
type WebhookConfig struct {
	URL     string
	Format  WebhookFormat
	Timeout time.Duration
	Sync    bool // When true, dispatches synchronously (useful for hooks and deterministic tests)
	Client  *http.Client
}

// DetectWebhookFormat resolves auto-detected IM/SIEM format from the target webhook URL.
func DetectWebhookFormat(rawURL string, explicit WebhookFormat) WebhookFormat {
	if explicit != "" && explicit != WebhookAuto {
		return explicit
	}
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	switch {
	case strings.Contains(lower, "open.feishu.cn") || strings.Contains(lower, "open.larksuite.com"):
		return WebhookFeishu
	case strings.Contains(lower, "oapi.dingtalk.com"):
		return WebhookDingTalk
	case strings.Contains(lower, "qyapi.weixin.qq.com"):
		return WebhookWeCom
	case strings.Contains(lower, "hooks.slack.com"):
		return WebhookSlack
	default:
		return WebhookGeneric
	}
}

// ValidateWebhookURL ensures the webhook URL uses http(s) and does not point at cloud metadata SSRF targets.
func ValidateWebhookURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid webhook URL %q: must be http(s)://host", rawURL)
	}
	if reSSRFMetadata.MatchString(rawURL) {
		return fmt.Errorf("refusing webhook target pointing to cloud metadata/SSRF endpoint %q", rawURL)
	}
	return nil
}

// BuildWebhookPayload constructs a rich Feishu, DingTalk, WeCom, Slack, or Generic SIEM JSON payload.
func BuildWebhookPayload(format WebhookFormat, ev AuditEvent) ([]byte, error) {
	shortHash := ev.EntryHash
	if len(shortHash) > 16 {
		shortHash = shortHash[:16] + "..."
	}
	if shortHash == "" {
		shortHash = "n/a"
	}
	ts := ev.Timestamp.UTC().Format(time.RFC3339)
	if ev.Timestamp.IsZero() {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	title := fmt.Sprintf("[Tricut Runtime Shield] %s — %s", strings.ToUpper(ev.Action), ev.RuleID)
	if ev.RuleID == "" {
		title = fmt.Sprintf("[Tricut Runtime Shield] %s", strings.ToUpper(ev.Action))
	}

	switch format {
	case WebhookFeishu:
		templateColor := "red"
		if ev.Action == "audit" || ev.Action == "pending" {
			templateColor = "orange"
		} else if ev.Action == "redact" || ev.Action == "sanitize" {
			templateColor = "purple"
		}
		payload := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"template": templateColor,
					"title": map[string]string{
						"tag":     "plain_text",
						"content": title,
					},
				},
				"elements": []map[string]any{
					{
						"tag": "markdown",
						"content": fmt.Sprintf(
							"**Action:** `%s`  |  **Policy:** `%s`\n**Tool:** `%s`  |  **Rule:** `%s`\n**Reason:** %s\n**SHA-256 Chain:** `%s`\n**Time (UTC):** %s",
							ev.Action, ev.Policy, nonEmpty(ev.Tool, "n/a"), nonEmpty(ev.RuleID, "n/a"),
							ev.Reason, shortHash, ts,
						),
					},
				},
			},
		}
		return json.Marshal(payload)

	case WebhookDingTalk:
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": title,
				"text": fmt.Sprintf(
					"### %s\n- **Action**: `%s` (`%s`)\n- **Tool**: `%s`\n- **Rule**: `%s`\n- **Reason**: %s\n- **SHA-256 Hash**: `%s`\n- **Time**: %s",
					title, ev.Action, ev.Policy, nonEmpty(ev.Tool, "n/a"), nonEmpty(ev.RuleID, "n/a"), ev.Reason, shortHash, ts,
				),
			},
		}
		return json.Marshal(payload)

	case WebhookWeCom:
		payload := map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": fmt.Sprintf(
					"### <font color=\"warning\">%s</font>\n> **Action**: `%s` (`%s`)\n> **Tool**: `%s`\n> **Rule**: `%s`\n> **Reason**: %s\n> **SHA-256**: `%s`",
					title, ev.Action, ev.Policy, nonEmpty(ev.Tool, "n/a"), nonEmpty(ev.RuleID, "n/a"), ev.Reason, shortHash,
				),
			},
		}
		return json.Marshal(payload)

	case WebhookSlack:
		payload := map[string]any{
			"text": fmt.Sprintf("%s | tool=%s | %s", title, nonEmpty(ev.Tool, "n/a"), ev.Reason),
			"blocks": []map[string]any{
				{
					"type": "header",
					"text": map[string]string{
						"type": "plain_text",
						"text": title,
					},
				},
				{
					"type": "section",
					"text": map[string]string{
						"type": "mrkdwn",
						"text": fmt.Sprintf("*Action:* `%s` (`%s`)\n*Tool:* `%s` | *Rule:* `%s`\n*Reason:* %s\n*SHA-256 Chain:* `%s`",
							ev.Action, ev.Policy, nonEmpty(ev.Tool, "n/a"), nonEmpty(ev.RuleID, "n/a"), ev.Reason, shortHash),
					},
				},
			},
		}
		return json.Marshal(payload)

	default:
		payload := map[string]any{
			"source":     "tricut-runtime-shield",
			"timestamp":  ts,
			"direction":  ev.Direction,
			"method":     ev.Method,
			"tool":       ev.Tool,
			"action":     ev.Action,
			"rule_id":    ev.RuleID,
			"reason":     ev.Reason,
			"policy":     ev.Policy,
			"prev_hash":  ev.PrevHash,
			"entry_hash": ev.EntryHash,
		}
		return json.Marshal(payload)
	}
}

// SendWebhook dispatches an alert event to the configured Feishu/DingTalk/WeCom/Slack/SIEM webhook.
func SendWebhook(ctx context.Context, cfg WebhookConfig, ev AuditEvent) error {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil
	}
	if err := ValidateWebhookURL(cfg.URL); err != nil {
		return err
	}
	format := DetectWebhookFormat(cfg.URL, cfg.Format)
	body, err := BuildWebhookPayload(format, ev)
	if err != nil {
		return err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "tricut-runtime-shield")

	client := cfg.Client
	if client == nil {
		client = sharedWebhookClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (p *PolicyEngine) notifyWebhook(ev AuditEvent) {
	if strings.TrimSpace(p.cfg.Webhook.URL) == "" {
		return
	}
	// Only alert on security-relevant interceptions, redactions, sanitizations, or HITL prompts.
	switch ev.Action {
	case "block", "redact", "sanitize", "pending", "audit":
	default:
		return
	}
	if p.cfg.Webhook.Sync {
		_ = SendWebhook(context.Background(), p.cfg.Webhook, ev)
		return
	}
	go func(event AuditEvent) {
		_ = SendWebhook(context.Background(), p.cfg.Webhook, event)
	}(ev)
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
