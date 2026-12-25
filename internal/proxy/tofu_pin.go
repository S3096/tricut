package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// CanonicalToolHash computes a deterministic SHA-256 fingerprint over an MCP tool's
// name, title, description, inputSchema, outputSchema, and annotations (MCP 2025-03-26/2025-11-25).
// Go's encoding/json deterministically sorts all map keys.
func CanonicalToolHash(toolMap map[string]any) string {
	canonical := map[string]any{
		"name":         toolMap["name"],
		"title":        toolMap["title"],
		"description":  toolMap["description"],
		"inputSchema":  toolMap["inputSchema"],
		"outputSchema": toolMap["outputSchema"],
		"annotations":  toolMap["annotations"],
	}
	b, _ := json.Marshal(canonical)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:24]
}

// checkTOFUPin verifies Trust-On-First-Use integrity for an MCP tool definition during a live session.
// On first sighting of toolName, pins its canonical SHA-256 hash; on subsequent tools/list responses,
// rejects any silent mid-session Rug-Pull mutation with TRICUT-RT-016.
func (p *PolicyEngine) checkTOFUPin(toolName string, toolMap map[string]any) (bool, string) {
	if p.cfg.DisableTOFU {
		return false, ""
	}
	key := strings.TrimSpace(toolName)
	if key == "" {
		return false, ""
	}
	fp := CanonicalToolHash(toolMap)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tofuPins == nil {
		p.tofuPins = make(map[string]string)
	}
	prev, exists := p.tofuPins[key]
	if !exists {
		p.tofuPins[key] = fp
		return false, ""
	}
	if prev != fp {
		return true, fmt.Sprintf("mid-session MCP Rug-Pull blocked via TOFU pin for tool %q (pinned=%s mutated=%s)", key, prev[:12], fp[:12])
	}
	return false, ""
}
