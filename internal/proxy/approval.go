package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ApprovalDecision represents the human-in-the-loop (HITL) verdict for an intercepted MCP tool call.
type ApprovalDecision string

const (
	DecisionPending      ApprovalDecision = "pending"
	DecisionAllowOnce    ApprovalDecision = "allow_once"
	DecisionAllowSession ApprovalDecision = "allow_session"
	DecisionDeny         ApprovalDecision = "deny"
	DecisionTimeout      ApprovalDecision = "timeout"
)

// PendingApproval represents a single suspended MCP tool invocation awaiting human approval.
type PendingApproval struct {
	ID        string           `json:"id"`
	Timestamp time.Time        `json:"timestamp"`
	Tool      string           `json:"tool"`
	RuleID    string           `json:"rule_id"`
	Reason    string           `json:"reason"`
	Arguments string           `json:"arguments,omitempty"`
	Status    ApprovalDecision `json:"status"`
	DecidedAt *time.Time       `json:"decided_at,omitempty"`
}

var approvalFileMu sync.Mutex

// NewApprovalID generates a short cryptographically random identifier for a HITL approval ticket.
func NewApprovalID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "apr-" + hex.EncodeToString(b)
}

// LoadApprovals reads the JSON approval queue from disk (returns empty slice if absent).
func LoadApprovals(path string) []PendingApproval {
	if path == "" {
		return []PendingApproval{}
	}
	approvalFileMu.Lock()
	defer approvalFileMu.Unlock()
	return loadApprovalsUnlocked(path)
}

func loadApprovalsUnlocked(path string) []PendingApproval {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return []PendingApproval{}
	}
	var list []PendingApproval
	if err := json.Unmarshal(raw, &list); err != nil {
		return []PendingApproval{}
	}
	return list
}

func saveApprovalsUnlocked(path string, list []PendingApproval) error {
	if len(list) > 100 {
		list = list[len(list)-100:]
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EnqueueApproval appends a pending approval request atomically to the shared approval queue file.
func EnqueueApproval(path string, req PendingApproval) error {
	if path == "" {
		return fmt.Errorf("approval file path is empty")
	}
	approvalFileMu.Lock()
	defer approvalFileMu.Unlock()
	list := loadApprovalsUnlocked(path)
	if req.ID == "" {
		req.ID = NewApprovalID()
	}
	if req.Timestamp.IsZero() {
		req.Timestamp = time.Now().UTC()
	}
	if req.Status == "" {
		req.Status = DecisionPending
	}
	list = append(list, req)
	return saveApprovalsUnlocked(path, list)
}

// DecideApproval records a human operator's decision for an existing pending approval ticket.
func DecideApproval(path, id string, decision ApprovalDecision) (PendingApproval, error) {
	if path == "" {
		return PendingApproval{}, fmt.Errorf("approval file path is empty")
	}
	switch decision {
	case DecisionAllowOnce, DecisionAllowSession, DecisionDeny, DecisionTimeout:
	default:
		return PendingApproval{}, fmt.Errorf("invalid approval decision %q", decision)
	}
	approvalFileMu.Lock()
	defer approvalFileMu.Unlock()
	list := loadApprovalsUnlocked(path)
	for i := range list {
		if list[i].ID == id {
			now := time.Now().UTC()
			list[i].Status = decision
			list[i].DecidedAt = &now
			if err := saveApprovalsUnlocked(path, list); err != nil {
				return PendingApproval{}, err
			}
			return list[i], nil
		}
	}
	return PendingApproval{}, fmt.Errorf("approval id %q not found", id)
}

// lookupApprovalStatus checks the latest status of an approval ticket in the shared file.
func lookupApprovalStatus(path, id string) ApprovalDecision {
	approvalFileMu.Lock()
	defer approvalFileMu.Unlock()
	list := loadApprovalsUnlocked(path)
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].ID == id {
			return list[i].Status
		}
	}
	return DecisionPending
}
