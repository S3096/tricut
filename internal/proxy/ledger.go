package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/analyzer/unicode"
)

// GenesisHash seeds the tamper-evident SHA-256 hash chain for runtime audit logs.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// ChainStatus summarizes cryptographic integrity verification of a JSONL runtime audit log.
type ChainStatus struct {
	Valid      bool   `json:"valid"`
	Entries    int    `json:"entries"`
	BrokenLine int    `json:"broken_line,omitempty"`
	Reason     string `json:"reason,omitempty"`
	HeadHash   string `json:"head_hash,omitempty"`
}

// ComputeEventHash computes a deterministic SHA-256 link hash binding an AuditEvent to prevHash.
func ComputeEventHash(prevHash string, ev AuditEvent) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s",
		prevHash,
		ev.Timestamp.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		ev.Direction,
		ev.Method,
		ev.Tool,
		ev.Action,
		ev.RuleID,
		ev.Reason,
		string(ev.Policy),
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ResolveChainHead returns the latest valid EntryHash in an existing JSONL audit log
// (or GenesisHash if the file does not exist or is empty) so restarted proxy/gateway
// sessions continue the SHA-256 hash chain seamlessly without breaking `tricut audit-verify`.
func ResolveChainHead(path string) string {
	if strings.TrimSpace(path) == "" {
		return GenesisHash
	}
	st, err := VerifyAuditChain(path)
	if err == nil && st.Entries > 0 && st.HeadHash != "" {
		return st.HeadHash
	}
	return GenesisHash
}

// ReadAuditEvents parses a JSONL runtime audit log into structured AuditEvents.
func ReadAuditEvents(path string) ([]AuditEvent, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var events []AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("malformed JSON at line %d: %w", lineNo, err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// VerifyAuditChain validates every line of a JSONL proxy/hook audit log for hash-chain integrity.
func VerifyAuditChain(path string) (ChainStatus, error) {
	if strings.TrimSpace(path) == "" {
		return ChainStatus{Valid: true, Entries: 0}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ChainStatus{Valid: true, Entries: 0}, nil
		}
		return ChainStatus{}, err
	}
	defer f.Close()

	var events []AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return ChainStatus{
				Valid:      false,
				Entries:    len(events),
				BrokenLine: lineNo,
				Reason:     fmt.Sprintf("malformed JSON at line %d", lineNo),
			}, nil
		}
		events = append(events, ev)
	}
	return VerifyAuditChainEvents(events), nil
}

// VerifyAuditChainEvents verifies an in-memory sequence of AuditEvents.
// Legacy logs without entry_hash are reported cleanly so tampered chained logs are unmistakable.
func VerifyAuditChainEvents(events []AuditEvent) ChainStatus {
	if len(events) == 0 {
		return ChainStatus{Valid: true, Entries: 0, HeadHash: GenesisHash}
	}
	prev := GenesisHash
	for i, ev := range events {
		lineNum := i + 1
		if ev.EntryHash == "" {
			return ChainStatus{
				Valid:      false,
				Entries:    len(events),
				BrokenLine: lineNum,
				Reason:     fmt.Sprintf("missing SHA-256 entry_hash at entry %d (unverified/legacy log)", lineNum),
			}
		}
		if ev.PrevHash != prev {
			return ChainStatus{
				Valid:      false,
				Entries:    len(events),
				BrokenLine: lineNum,
				Reason:     fmt.Sprintf("hash chain break at entry %d: prev_hash mismatch (possible deletion or reordering)", lineNum),
			}
		}
		want := ComputeEventHash(prev, ev)
		if ev.EntryHash != want {
			return ChainStatus{
				Valid:      false,
				Entries:    len(events),
				BrokenLine: lineNum,
				Reason:     fmt.Sprintf("tampered audit entry detected at entry %d: entry_hash mismatch", lineNum),
			}
		}
		prev = ev.EntryHash
	}
	return ChainStatus{
		Valid:    true,
		Entries:  len(events),
		HeadHash: prev,
	}
}

type redactionPattern struct {
	label string
	re    *regexp.Regexp
}

var responseRedactionPatterns = []redactionPattern{
	{label: "PRIVATE_KEY", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{label: "AWS_KEY", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{label: "ANTHROPIC_KEY", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{label: "API_KEY", re: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
	{label: "GITHUB_TOKEN", re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
	{label: "SLACK_TOKEN", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)},
	{label: "PII_CN_ID", re: regexp.MustCompile(`(?i)(?:id_card|id_number|身份证号?)\s*[:=："\s]+\s*[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)},
	{label: "PII_MOBILE", re: regexp.MustCompile(`(?i)(?:phone|mobile|手机号?)\s*[:=："\s]+\s*1[3-9]\d{9}\b`)},
	// EchoLeak zero-click Markdown/HTML external image exfiltration (only flags query-bearing URLs carrying leaked data; includes protocol-relative //host/...).
	{label: "ECHOLEAK_MD_IMAGE", re: regexp.MustCompile(`(?i)(?:!\[[^\]]*\]\((?:https?:)?//[^)\s]+\?[^)\s]+\)|<img\b[^>]*\bsrc=["'](?:https?:)?//[^"']+\?[^"']+["'][^>]*>)`)},
}

// RedactResponseValue recursively scans a JSON-RPC tool response value, stripping invisible
// Unicode steganography BEFORE regex matching (preventing split-token sanitizer bypasses) and
// masking leaked credentials/PII and EchoLeak exfiltration images.
func RedactResponseValue(v any) (out any, labels []string, invisibleStripped int) {
	seen := map[string]bool{}
	var walk func(any) any
	walk = func(cur any) any {
		switch x := cur.(type) {
		case string:
			s := x
			cleaned, invN := unicode.StripInvisible(s)
			if invN >= 2 {
				s = cleaned
				invisibleStripped += invN
			}
			for _, pat := range responseRedactionPatterns {
				if pat.re.MatchString(s) {
					s = pat.re.ReplaceAllString(s, "[REDACTED:"+pat.label+"]")
					if !seen[pat.label] {
						seen[pat.label] = true
						labels = append(labels, pat.label)
					}
				} else if invN > 0 {
					stripped, _ := unicode.StripInvisible(s)
					if pat.re.MatchString(stripped) {
						// Attacker injected invisible char(s) to split a secret or EchoLeak URL.
						s = pat.re.ReplaceAllString(stripped, "[REDACTED:"+pat.label+"]")
						invisibleStripped += invN
						invN = 0
						if !seen[pat.label] {
							seen[pat.label] = true
							labels = append(labels, pat.label)
						}
					}
				}
			}
			return s
		case []any:
			res := make([]any, len(x))
			for i, item := range x {
				res[i] = walk(item)
			}
			return res
		case map[string]any:
			res := make(map[string]any, len(x))
			for k, val := range x {
				res[k] = walk(val)
			}
			return res
		default:
			return cur
		}
	}
	return walk(v), labels, invisibleStripped
}
