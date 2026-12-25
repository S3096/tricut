package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/netutil"
)

// PolicyBaseline specifies minimum fleet compliance thresholds enforced by an org policy bundle.
type PolicyBaseline struct {
	MinScore          int      `json:"min_score"`
	MaxTrifectaChains int      `json:"max_trifecta_chains"`
	ForbiddenMCPs     []string `json:"forbidden_mcps,omitempty"`
	ForbiddenAdapters []string `json:"forbidden_adapters,omitempty"`
}

// SignedPolicyBundle is a versioned, Ed25519-signed `.tricut.yaml` policy distributed by Tricut Hub.
type SignedPolicyBundle struct {
	Org         string         `json:"org"`
	Version     int            `json:"version"`
	PublishedAt time.Time      `json:"published_at"`
	PublishedBy string         `json:"published_by,omitempty"`
	YAMLPolicy  string         `json:"yaml_policy"`
	Baseline    PolicyBaseline `json:"baseline"`
	SHA256      string         `json:"sha256"`
	Signature   string         `json:"signature"`
	KeyID       string         `json:"key_id,omitempty"`
}

// NodeDriftAlert flags one workstation or CI repo that drifted below its org policy baseline.
type NodeDriftAlert struct {
	Org            string   `json:"org"`
	Node           string   `json:"node"`
	Team           string   `json:"team,omitempty"`
	Score          int      `json:"score"`
	TrifectaChains int      `json:"trifecta_chains"`
	Violations     []string `json:"violations"`
}

// DriftReport summarizes fleet-wide policy compliance drift for an org.
type DriftReport struct {
	Org            string           `json:"org"`
	PolicyVersion  int              `json:"policy_version"`
	TotalNodes     int              `json:"total_nodes"`
	CompliantNodes int              `json:"compliant_nodes"`
	DriftedNodes   int              `json:"drifted_nodes"`
	Alerts         []NodeDriftAlert `json:"alerts"`
}

func canonicalPolicyPayload(b SignedPolicyBundle) []byte {
	canon := struct {
		Org         string         `json:"org"`
		Version     int            `json:"version"`
		PublishedAt string         `json:"published_at"`
		PublishedBy string         `json:"published_by"`
		YAMLPolicy  string         `json:"yaml_policy"`
		Baseline    PolicyBaseline `json:"baseline"`
		KeyID       string         `json:"key_id"`
	}{
		Org:         normalizeOrg(b.Org),
		Version:     b.Version,
		PublishedAt: b.PublishedAt.UTC().Format(time.RFC3339Nano),
		PublishedBy: strings.TrimSpace(b.PublishedBy),
		YAMLPolicy:  b.YAMLPolicy,
		Baseline:    b.Baseline,
		KeyID:       strings.TrimSpace(b.KeyID),
	}
	raw, _ := json.Marshal(canon)
	return raw
}

// SignPolicyBundle computes the canonical SHA-256 digest and Ed25519 signature for a policy bundle.
func SignPolicyBundle(b SignedPolicyBundle, priv ed25519.PrivateKey) (SignedPolicyBundle, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedPolicyBundle{}, fmt.Errorf("invalid Ed25519 private key length")
	}
	b.Org = normalizeOrg(b.Org)
	if b.Version <= 0 {
		b.Version = 1
	}
	if b.PublishedAt.IsZero() {
		b.PublishedAt = time.Now().UTC()
	}
	payload := canonicalPolicyPayload(b)
	sum := sha256.Sum256(payload)
	b.SHA256 = hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, payload)
	b.Signature = base64.StdEncoding.EncodeToString(sig)
	return b, nil
}

// VerifyPolicyBundle cryptographically verifies a policy bundle's SHA-256 digest and Ed25519 signature.
func VerifyPolicyBundle(b SignedPolicyBundle, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key length")
	}
	payload := canonicalPolicyPayload(b)
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])
	if b.SHA256 != wantHash {
		return fmt.Errorf("policy bundle SHA-256 mismatch (expected %s, got %s)", wantHash, b.SHA256)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid Ed25519 signature encoding")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("Ed25519 signature verification FAILED for org %q policy v%d", b.Org, b.Version)
	}
	return nil
}

// PublishPolicy persists a versioned org policy bundle (monotonically incrementing version if unset).
func (s *Store) PublishPolicy(b SignedPolicyBundle) (SignedPolicyBundle, error) {
	b.Org = normalizeOrg(b.Org)
	if strings.TrimSpace(b.YAMLPolicy) == "" && b.Baseline.MinScore == 0 && b.Baseline.MaxTrifectaChains == 0 && len(b.Baseline.ForbiddenMCPs) == 0 {
		return SignedPolicyBundle{}, fmt.Errorf("policy bundle must specify yaml_policy or baseline thresholds")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policies == nil {
		s.policies = make(map[string]SignedPolicyBundle)
	}
	if prev, ok := s.policies[b.Org]; ok && b.Version <= prev.Version {
		b.Version = prev.Version + 1
	} else if b.Version <= 0 {
		b.Version = 1
	}
	if b.PublishedAt.IsZero() {
		b.PublishedAt = time.Now().UTC()
	}
	if b.SHA256 == "" {
		sum := sha256.Sum256(canonicalPolicyPayload(b))
		b.SHA256 = hex.EncodeToString(sum[:])
	}
	s.policies[b.Org] = b
	if err := s.appendWALLocked("policy", b); err != nil {
		return SignedPolicyBundle{}, err
	}
	return b, nil
}

// LatestPolicy returns the latest published policy bundle for an organization.
func (s *Store) LatestPolicy(org string) (SignedPolicyBundle, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pb, ok := s.policies[normalizeOrg(org)]
	return pb, ok
}

// EvaluateDrift checks every reporting node in orgScope against its active policy baseline.
func (s *Store) EvaluateDrift(orgScope string) DriftReport {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rep := DriftReport{Org: orgScope}
	var nodes []FleetReport
	for _, r := range s.latestNode {
		rOrg := normalizeOrg(r.Org)
		if orgScope != "*" && !strings.EqualFold(rOrg, orgScope) {
			continue
		}
		nodes = append(nodes, r)
	}
	rep.TotalNodes = len(nodes)
	if orgScope != "*" {
		if pb, ok := s.policies[normalizeOrg(orgScope)]; ok {
			rep.PolicyVersion = pb.Version
		}
	} else if pb, ok := s.policies["default"]; ok {
		rep.PolicyVersion = pb.Version
	}

	for _, n := range nodes {
		nOrg := normalizeOrg(n.Org)
		pb, ok := s.policies[nOrg]
		if !ok {
			pb, ok = s.policies["default"]
		}
		if !ok {
			rep.CompliantNodes++
			continue
		}
		var viols []string
		if pb.Baseline.MinScore > 0 && n.Score < pb.Baseline.MinScore {
			viols = append(viols, fmt.Sprintf("score %d < policy min_score %d", n.Score, pb.Baseline.MinScore))
		}
		if pb.Baseline.MaxTrifectaChains >= 0 && n.TrifectaChains > pb.Baseline.MaxTrifectaChains {
			viols = append(viols, fmt.Sprintf("trifecta_chains %d > policy max %d", n.TrifectaChains, pb.Baseline.MaxTrifectaChains))
		}
		for _, fm := range pb.Baseline.ForbiddenMCPs {
			fmLow := strings.ToLower(strings.TrimSpace(fm))
			if fmLow == "" {
				continue
			}
			for _, m := range n.MCPServers {
				if strings.Contains(strings.ToLower(m.Name), fmLow) {
					viols = append(viols, fmt.Sprintf("forbidden MCP server %q installed", m.Name))
					break
				}
			}
		}
		for _, fa := range pb.Baseline.ForbiddenAdapters {
			faLow := strings.ToLower(strings.TrimSpace(fa))
			if faLow == "" {
				continue
			}
			for _, m := range n.MCPServers {
				if strings.EqualFold(m.Adapter, faLow) {
					viols = append(viols, fmt.Sprintf("forbidden adapter %q active", m.Adapter))
					break
				}
			}
		}
		if len(viols) == 0 {
			rep.CompliantNodes++
			continue
		}
		rep.DriftedNodes++
		rep.Alerts = append(rep.Alerts, NodeDriftAlert{
			Org:            nOrg,
			Node:           n.Node,
			Team:           n.Team,
			Score:          n.Score,
			TrifectaChains: n.TrifectaChains,
			Violations:     viols,
		})
	}
	sort.Slice(rep.Alerts, func(i, j int) bool {
		if rep.Alerts[i].Score != rep.Alerts[j].Score {
			return rep.Alerts[i].Score < rep.Alerts[j].Score
		}
		return rep.Alerts[i].Node < rep.Alerts[j].Node
	})
	return rep
}

// PullSignedPolicy fetches the latest policy bundle from a Tricut Hub and cryptographically
// verifies its Ed25519 signature (if pubKey is supplied) before returning it to the caller.
func PullSignedPolicy(ctx context.Context, hubURL, apiKey, org string, pub ed25519.PublicKey) (SignedPolicyBundle, error) {
	u := strings.TrimRight(strings.TrimSpace(hubURL), "/") + "/api/hub/policies/latest"
	if strings.TrimSpace(org) != "" {
		u += "?org=" + url.QueryEscape(normalizeOrg(org))
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return SignedPolicyBundle{}, err
	}
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("X-Tricut-Hub-Key", apiKey)
	}
	resp, err := netutil.NewHTTPClient(8 * time.Second).Do(req)
	if err != nil {
		return SignedPolicyBundle{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 400 {
		return SignedPolicyBundle{}, fmt.Errorf("hub policy pull failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var bundle SignedPolicyBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return SignedPolicyBundle{}, fmt.Errorf("decode signed policy bundle: %w", err)
	}
	if len(pub) == ed25519.PublicKeySize {
		if err := VerifyPolicyBundle(bundle, pub); err != nil {
			return SignedPolicyBundle{}, err
		}
	}
	return bundle, nil
}
