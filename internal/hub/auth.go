package hub

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Role defines RBAC privilege tiers for Tricut Hub multi-tenant API access.
type Role string

const (
	RoleAdmin    Role = "admin"    // Full org read/write, policy publishing, audit log access
	RoleIngestor Role = "ingestor" // Scoped telemetry ingest + policy pull only
	RoleViewer   Role = "viewer"   // Read-only overview, trends, drift, export strictly within org/team
)

// RBACKeyConfig configures a scoped multi-tenant API key (loaded from --rbac-config or Options).
type RBACKeyConfig struct {
	Name   string `json:"name"`
	Secret string `json:"secret,omitempty"`   // Plaintext secret (hashed with SHA-256 on load)
	SHA256 string `json:"sha256,omitempty"`   // Pre-hashed SHA-256 hex digest of secret
	Role   Role   `json:"role"`               // "admin" | "ingestor" | "viewer"
	Org    string `json:"org"`                // Tenant org ("default", "acme", or "*" for global admin)
	Team   string `json:"team,omitempty"`     // Optional team filter scope
}

// Principal is the authenticated identity derived from an incoming Hub request.
type Principal struct {
	Name          string `json:"name"`
	Role          Role   `json:"role"`
	Org           string `json:"org"`
	Team          string `json:"team,omitempty"`
	Authenticated bool   `json:"authenticated"`
}

// AdminAuditEntry records one tamper-evident SHA-256 hash-chained control-plane audit event.
type AdminAuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	Role      Role      `json:"role"`
	Org       string    `json:"org"`
	Action    string    `json:"action"` // "policy.publish" | "auth.denied" | "ingest.scan" | "export.csv"
	Target    string    `json:"target,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	PrevHash  string    `json:"prev_hash"`
	EntryHash string    `json:"entry_hash"`
}

const adminAuditGenesis = "0000000000000000000000000000000000000000000000000000000000000000"

type hashedKeyEntry struct {
	name      string
	digestHex string
	role      Role
	org       string
	team      string
}

type rbacAuthorizer struct {
	rbacEnabled bool
	legacyKey   string
	keys        []hashedKeyEntry
}

func newRBACAuthorizer(legacyAPIKey string, rbacConfigs []RBACKeyConfig) *rbacAuthorizer {
	a := &rbacAuthorizer{
		legacyKey: strings.TrimSpace(legacyAPIKey),
	}
	for _, kc := range rbacConfigs {
		digest := strings.ToLower(strings.TrimSpace(kc.SHA256))
		if digest == "" && strings.TrimSpace(kc.Secret) != "" {
			sum := sha256.Sum256([]byte(strings.TrimSpace(kc.Secret)))
			digest = hex.EncodeToString(sum[:])
		}
		if len(digest) != 64 {
			continue
		}
		role := Role(strings.ToLower(strings.TrimSpace(string(kc.Role))))
		if role != RoleAdmin && role != RoleIngestor && role != RoleViewer {
			continue
		}
		org := strings.TrimSpace(kc.Org)
		if org == "" {
			org = "default"
		}
		name := strings.TrimSpace(kc.Name)
		if name == "" {
			name = string(role) + "@" + org
		}
		a.keys = append(a.keys, hashedKeyEntry{
			name:      name,
			digestHex: digest,
			role:      role,
			org:       org,
			team:      strings.TrimSpace(kc.Team),
		})
	}
	a.rbacEnabled = len(a.keys) > 0
	return a
}

// LoadRBACConfig reads a JSON RBAC key configuration file (`{"keys": [...]}` or `[...]`).
func LoadRBACConfig(path string) ([]RBACKeyConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --rbac-config %q: %w", path, err)
	}
	var wrapped struct {
		Keys []RBACKeyConfig `json:"keys"`
	}
	if err := json.Unmarshal(b, &wrapped); err == nil && len(wrapped.Keys) > 0 {
		return wrapped.Keys, nil
	}
	var direct []RBACKeyConfig
	if err := json.Unmarshal(b, &direct); err != nil {
		return nil, fmt.Errorf("parse --rbac-config %q: %w", path, err)
	}
	return direct, nil
}

// ValidateListenSecurity enforces automatic fail-closed authentication whenever Tricut Hub
// binds to a non-loopback network interface (e.g. 0.0.0.0:8780 or LAN IP).
func ValidateListenSecurity(listenAddr string, opts Options) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		host = strings.TrimSpace(listenAddr)
	}
	if isLoopbackListenHost(host) {
		return nil
	}
	if strings.TrimSpace(opts.APIKey) == "" && len(opts.RBACKeys) == 0 {
		return fmt.Errorf("fail-closed security guard: binding Tricut Hub to non-loopback address %q requires --api-key (TRICUT_HUB_KEY) or --rbac-config", listenAddr)
	}
	return nil
}

func isLoopbackListenHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "127.0.0.1" || h == "localhost" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func extractRequestKey(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-Tricut-Hub-Key")); k != "" {
		return k
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

// authenticate checks credentials against RBAC keys (when configured) or legacy single APIKey.
// Returns (principal, ok).
func (a *rbacAuthorizer) authenticate(r *http.Request, requiredRoles ...Role) (Principal, bool) {
	rawKey := extractRequestKey(r)

	// Full Multi-Tenant RBAC mode: every API route requires a valid key matching requiredRoles.
	if a.rbacEnabled {
		if rawKey == "" {
			return Principal{}, false
		}
		sum := sha256.Sum256([]byte(rawKey))
		gotHex := hex.EncodeToString(sum[:])
		for _, k := range a.keys {
			if subtle.ConstantTimeCompare([]byte(gotHex), []byte(k.digestHex)) == 1 {
				if len(requiredRoles) > 0 && !roleAllowed(k.role, requiredRoles) {
					return Principal{Name: k.name, Role: k.role, Org: k.org, Team: k.team, Authenticated: true}, false
				}
				return Principal{Name: k.name, Role: k.role, Org: k.org, Team: k.team, Authenticated: true}, true
			}
		}
		return Principal{}, false
	}

	// Legacy single-key / localhost solo mode:
	// - Write/admin-only endpoints (where RoleViewer is NOT permitted) require legacyKey if set;
	// - Read-only viewer endpoints remain open on localhost solo mode when full RBAC is not configured.
	isWriteOrAdminOnly := !roleAllowed(RoleViewer, requiredRoles)
	if a.legacyKey != "" && isWriteOrAdminOnly {
		if subtle.ConstantTimeCompare([]byte(rawKey), []byte(a.legacyKey)) != 1 {
			return Principal{}, false
		}
		return Principal{Name: "api-key", Role: RoleAdmin, Org: "*", Authenticated: true}, true
	}
	return Principal{Name: "local-solo", Role: RoleAdmin, Org: "*", Authenticated: false}, true
}

func roleAllowed(have Role, allowed []Role) bool {
	for _, r := range allowed {
		if have == r {
			return true
		}
	}
	return false
}

// resolveOrgScope enforces strict cross-tenant isolation:
// a tenant-scoped principal can ONLY read/write within its own Org (never override via ?org=other).
func resolveOrgScope(p Principal, requestedOrg string) (string, error) {
	req := strings.TrimSpace(requestedOrg)
	if p.Org == "" || p.Org == "*" {
		if req == "" {
			return "*", nil
		}
		return normalizeOrg(req), nil
	}
	pOrg := normalizeOrg(p.Org)
	if req != "" && !strings.EqualFold(normalizeOrg(req), pOrg) {
		return "", fmt.Errorf("forbidden: principal org %q cannot access org %q", pOrg, req)
	}
	return pOrg, nil
}

func normalizeOrg(org string) string {
	o := strings.ToLower(strings.TrimSpace(org))
	if o == "" {
		return "default"
	}
	return o
}

func nodeKey(org, node string) string {
	return normalizeOrg(org) + "::" + strings.TrimSpace(node)
}

func computeAdminAuditHash(prev string, e AdminAuditEntry) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%s|%s",
		prev,
		e.Timestamp.UTC().Format(time.RFC3339Nano),
		e.Actor, e.Role, e.Org, e.Action, e.Target, e.Detail,
	)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAdminAuditChain cryptographically verifies per-org SHA-256 hash chains of Hub admin audit entries.
func VerifyAdminAuditChain(entries []AdminAuditEntry) bool {
	if len(entries) == 0 {
		return true
	}
	prevByOrg := make(map[string]string)
	for _, e := range entries {
		org := normalizeOrg(e.Org)
		prev, exists := prevByOrg[org]
		if !exists {
			prev = e.PrevHash
			if prev == "" {
				prev = adminAuditGenesis
			}
		}
		if e.PrevHash != prev {
			return false
		}
		if computeAdminAuditHash(prev, e) != e.EntryHash {
			return false
		}
		prevByOrg[org] = e.EntryHash
	}
	return true
}

// RecordAdminAudit appends a per-org SHA-256 hash-chained control-plane audit entry into memory and WAL.
func (s *Store) RecordAdminAudit(actor string, role Role, org, action, target, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	normOrg := normalizeOrg(org)
	if s.auditLastHashByOrg == nil {
		s.auditLastHashByOrg = make(map[string]string)
	}
	prev := s.auditLastHashByOrg[normOrg]
	if prev == "" {
		prev = adminAuditGenesis
	}
	ev := AdminAuditEntry{
		Timestamp: time.Now().UTC(),
		Actor:     actor,
		Role:      role,
		Org:       normOrg,
		Action:    action,
		Target:    target,
		Detail:    detail,
		PrevHash:  prev,
	}
	ev.EntryHash = computeAdminAuditHash(ev.PrevHash, ev)
	s.auditLastHashByOrg[normOrg] = ev.EntryHash
	s.adminAudit = append(s.adminAudit, ev)
	if len(s.adminAudit) > 500 {
		s.adminAudit = s.adminAudit[len(s.adminAudit)-500:]
	}
	_ = s.appendWALLocked("audit", ev)
}

// AdminAuditLog returns hash-chained admin audit entries scoped to orgScope ("*" returns all).
func (s *Store) AdminAuditLog(orgScope string) []AdminAuditEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AdminAuditEntry, 0, len(s.adminAudit))
	for _, e := range s.adminAudit {
		if orgScope != "*" && !strings.EqualFold(e.Org, orgScope) {
			continue
		}
		out = append(out, e)
	}
	return out
}
