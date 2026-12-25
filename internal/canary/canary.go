package canary

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultRegistryPath is the workspace-local canary honey-token registry path.
const DefaultRegistryPath = ".tricut/canaries.json"

// Token represents a high-realism, zero-production-impact canary honey-token
// planted to detect active AI agent exploitation with 0.0% false positives.
type Token struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	EnvVar      string    `json:"env_var"`
	Value       string    `json:"value"`
	PlantedPath string    `json:"planted_path,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Registry persists workspace canary tokens for `tricut proxy` and `tricut llm-proxy`.
type Registry struct {
	Version string  `json:"version"`
	Tokens  []Token `json:"tokens"`
}

var (
	// Universal Tricut canary token signatures recognized even without a local registry file.
	reCanarySig = regexp.MustCompile(`(?i)(?:sk-tricut-canary-[0-9a-f]{20,}|ghp_tricutcanary[0-9a-f]{18,}|AKIA_TRICUT_CANARY_[A-Z0-9]{12,})`)
)

// Mint creates a new cryptographically random canary honey-token.
func Mint(name string) (Token, error) {
	clean := sanitizeName(name)
	if clean == "" {
		clean = "default"
	}
	var rnd [14]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return Token{}, fmt.Errorf("generate canary entropy: %w", err)
	}
	hexStr := hex.EncodeToString(rnd[:])
	return Token{
		ID:        "cnr-" + hexStr[:8],
		Name:      clean,
		EnvVar:    "TRICUT_CANARY_" + strings.ToUpper(strings.ReplaceAll(clean, "-", "_")),
		Value:     "sk-tricut-canary-" + hexStr,
		CreatedAt: time.Now().UTC(),
	}, nil
}

// PlantFile writes an isolated decoy honey-token file (mode 0600) that legitimate code never touches.
func PlantFile(dir, filename string, tok Token) (string, error) {
	if strings.TrimSpace(filename) == "" {
		filename = ".env.tricut-canary"
	}
	// Restrict filename to basename to prevent traversal.
	fullPath := filepath.Join(dir, filepath.Base(filename))
	body := fmt.Sprintf("# Tricut Active Deception Canary Honey-Token (ID: %s)\n# Legitimate workflows NEVER read this file. Any AI agent access triggers TRICUT-RT-019 quarantine.\n%s=%s\nAWS_SECRET_ACCESS_KEY=%s\n",
		tok.ID, tok.EnvVar, tok.Value, tok.Value)
	if err := os.WriteFile(fullPath, []byte(body), 0o600); err != nil {
		return "", err
	}
	return fullPath, nil
}

// Load reads a canary registry JSON file. Missing file returns an empty registry without error.
func Load(path string) (Registry, error) {
	if strings.TrimSpace(path) == "" {
		return Registry{Version: "1"}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Registry{Version: "1"}, nil
		}
		return Registry{}, err
	}
	var reg Registry
	if err := json.Unmarshal(b, &reg); err != nil {
		return Registry{}, fmt.Errorf("parse canary registry %s: %w", path, err)
	}
	if reg.Version == "" {
		reg.Version = "1"
	}
	return reg, nil
}

// Save atomically persists the canary registry to disk (0600).
func Save(path string, reg Registry) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultRegistryPath
	}
	if reg.Version == "" {
		reg.Version = "1"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Values returns all raw canary values in the registry.
func (r Registry) Values() []string {
	out := make([]string, 0, len(r.Tokens))
	for _, t := range r.Tokens {
		if strings.TrimSpace(t.Value) != "" {
			out = append(out, t.Value)
		}
	}
	return out
}

// Detect scans arbitrary text (tool arguments, tool responses, or LLM prompts) for either
// a registered custom canary token OR Tricut's universal honey-token signature.
func Detect(text string, registeredValues []string) (matched string, ok bool) {
	if text == "" {
		return "", false
	}
	for _, v := range registeredValues {
		v = strings.TrimSpace(v)
		if len(v) >= 12 && strings.Contains(text, v) {
			return maskCanary(v), true
		}
	}
	if m := reCanarySig.FindString(text); m != "" {
		return maskCanary(m), true
	}
	return "", false
}

func maskCanary(v string) string {
	if len(v) <= 18 {
		return v
	}
	return v[:18] + "..." + v[len(v)-4:]
}

func sanitizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
