package hub

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// WALRecord is a single integrity-checked write-ahead log entry persisted on disk.
type WALRecord struct {
	Seq       uint64          `json:"seq"`
	Timestamp time.Time       `json:"timestamp"`
	Op        string          `json:"op"` // "report" | "event" | "policy" | "audit"
	Payload   json.RawMessage `json:"payload"`
	SHA256    string          `json:"sha256"`
}

// WALStatus summarizes the ACID storage health of the Hub control plane.
type WALStatus struct {
	Mode           string    `json:"mode"` // "acid-wal" | "memory"
	DataDir        string    `json:"data_dir,omitempty"`
	LastSeq        uint64    `json:"last_seq"`
	SnapshotSeq    uint64    `json:"snapshot_seq"`
	WALRecords     int       `json:"wal_records"`
	CorruptSkipped int       `json:"corrupt_skipped"`
	IntegrityOK    bool      `json:"integrity_ok"`
	LastCompacted  time.Time `json:"last_compacted,omitempty"`
}

type hubSnapshot struct {
	Version       int                           `json:"version"`
	SnapshotSeq   uint64                        `json:"snapshot_seq"`
	SavedAt       time.Time                     `json:"saved_at"`
	LatestNode    map[string]FleetReport        `json:"latest_node"`
	NodeHistory   map[string][]ScorePoint       `json:"node_history"`
	Events        []FleetEvent                  `json:"events"`
	Policies           map[string]SignedPolicyBundle `json:"policies,omitempty"`
	AdminAudit         []AdminAuditEntry             `json:"admin_audit,omitempty"`
	AuditLastHashByOrg map[string]string             `json:"audit_last_hash_by_org,omitempty"`
	Checksum           string                        `json:"checksum"`
}

func computeWALDigest(seq uint64, op string, payload json.RawMessage) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|", seq, op)
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

func computeSnapshotDigest(snap hubSnapshot) string {
	snap.Checksum = ""
	b, _ := json.Marshal(snap)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Store) appendWALLocked(op string, value any) error {
	if s.walFile == "" {
		return nil
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	s.walSeq++
	rec := WALRecord{
		Seq:       s.walSeq,
		Timestamp: time.Now().UTC(),
		Op:        op,
		Payload:   payload,
		SHA256:    computeWALDigest(s.walSeq, op, payload),
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.walFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(line, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	if cerr != nil {
		return cerr
	}
	s.walRecords++
	// Auto-compact cleanly every 256 WAL appends to keep boot recovery fast.
	if s.walRecords >= 256 {
		_ = s.compactLocked()
	}
	return nil
}

// Compact atomically writes a checksummed point-in-time snapshot (fsync + atomic rename)
// and truncates replayed WAL entries.
func (s *Store) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.compactLocked()
}

func (s *Store) compactLocked() error {
	if s.snapshotFile == "" {
		return nil
	}
	snap := hubSnapshot{
		Version:       1,
		SnapshotSeq:   s.walSeq,
		SavedAt:       time.Now().UTC(),
		LatestNode:    s.latestNode,
		NodeHistory:   s.nodeHistory,
		Events:        s.events,
		Policies:           s.policies,
		AdminAudit:         s.adminAudit,
		AuditLastHashByOrg: s.auditLastHashByOrg,
	}
	snap.Checksum = computeSnapshotDigest(snap)
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := s.snapshotFile + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.snapshotFile); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// Truncate compacted WAL cleanly.
	if s.walFile != "" {
		if wf, werr := os.OpenFile(s.walFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); werr == nil {
			_ = wf.Sync()
			_ = wf.Close()
		}
	}
	s.snapshotSeq = s.walSeq
	s.walRecords = 0
	s.lastCompacted = snap.SavedAt
	return nil
}

func (s *Store) loadWALAndSnapshot() {
	// 1. Load atomic snapshot if present and verify its SHA-256 digest.
	if s.snapshotFile != "" {
		if raw, err := os.ReadFile(s.snapshotFile); err == nil && len(raw) > 0 {
			var snap hubSnapshot
			if jerr := json.Unmarshal(raw, &snap); jerr == nil && snap.Checksum != "" {
				if snap.Checksum == computeSnapshotDigest(snap) {
					if snap.LatestNode != nil {
						s.latestNode = snap.LatestNode
					}
					if snap.NodeHistory != nil {
						s.nodeHistory = snap.NodeHistory
					}
					s.events = snap.Events
					if snap.Policies != nil {
						s.policies = snap.Policies
					}
					s.adminAudit = snap.AdminAudit
					if snap.AuditLastHashByOrg != nil {
						s.auditLastHashByOrg = snap.AuditLastHashByOrg
					}
					s.snapshotSeq = snap.SnapshotSeq
					s.walSeq = snap.SnapshotSeq
					s.lastCompacted = snap.SavedAt
				} else {
					s.corruptSkipped++
				}
			} else {
				s.corruptSkipped++
			}
		}
	}

	// 2. Replay WAL entries newer than snapshotSeq, verifying every entry's SHA-256 checksum.
	if s.walFile != "" {
		if f, err := os.Open(s.walFile); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				var rec WALRecord
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					s.corruptSkipped++
					continue
				}
				if rec.SHA256 != computeWALDigest(rec.Seq, rec.Op, rec.Payload) {
					s.corruptSkipped++
					continue
				}
				if rec.Seq <= s.snapshotSeq {
					continue
				}
				if rec.Seq > s.walSeq {
					s.walSeq = rec.Seq
				}
				s.walRecords++
				s.applyWALRecordLocked(rec)
			}
			_ = f.Close()
		}
	}
}

func (s *Store) applyWALRecordLocked(rec WALRecord) {
	switch rec.Op {
	case "report":
		var r FleetReport
		if err := json.Unmarshal(rec.Payload, &r); err == nil && r.Node != "" {
			r.Org = normalizeOrg(r.Org)
			key := nodeKey(r.Org, r.Node)
			s.latestNode[key] = r
			s.appendPointLocked(r)
		}
	case "event":
		var ev FleetEvent
		if err := json.Unmarshal(rec.Payload, &ev); err == nil {
			ev.Org = normalizeOrg(ev.Org)
			s.events = append(s.events, ev)
			if len(s.events) > 200 {
				s.events = s.events[len(s.events)-200:]
			}
		}
	case "policy":
		var pb SignedPolicyBundle
		if err := json.Unmarshal(rec.Payload, &pb); err == nil && pb.Version > 0 {
			pb.Org = normalizeOrg(pb.Org)
			s.policies[pb.Org] = pb
		}
	case "audit":
		var ae AdminAuditEntry
		if err := json.Unmarshal(rec.Payload, &ae); err == nil {
			s.adminAudit = append(s.adminAudit, ae)
			if len(s.adminAudit) > 500 {
				s.adminAudit = s.adminAudit[len(s.adminAudit)-500:]
			}
			if ae.EntryHash != "" {
				if s.auditLastHashByOrg == nil {
					s.auditLastHashByOrg = make(map[string]string)
				}
				s.auditLastHashByOrg[normalizeOrg(ae.Org)] = ae.EntryHash
			}
		}
	}
}

// StorageStatus returns the current ACID WAL + atomic snapshot health metrics.
func (s *Store) StorageStatus() WALStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mode := "acid-wal"
	dataDir := ""
	if s.walFile == "" {
		mode = "memory"
	} else {
		dataDir = filepath.Dir(s.walFile)
	}
	return WALStatus{
		Mode:           mode,
		DataDir:        dataDir,
		LastSeq:        s.walSeq,
		SnapshotSeq:    s.snapshotSeq,
		WALRecords:     s.walRecords,
		CorruptSkipped: s.corruptSkipped,
		IntegrityOK:    s.corruptSkipped == 0 && VerifyAdminAuditChain(s.adminAudit),
		LastCompacted:  s.lastCompacted,
	}
}
