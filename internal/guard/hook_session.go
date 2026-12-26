package guard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/proxy"
)

const (
	hookSessionTTL      = 4 * time.Hour
	hookSessionMaxFiles = 128
)

func defaultHookStateDir() string {
	if envDir := strings.TrimSpace(os.Getenv("TRICUT_HOOK_STATE_DIR")); envDir != "" {
		return envDir
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(cacheDir) == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || strings.TrimSpace(home) == "" {
			return filepath.Join(os.TempDir(), "tricut-hook-sessions")
		}
		cacheDir = filepath.Join(home, ".cache")
	}
	return filepath.Join(cacheDir, "tricut", "hook-sessions")
}

func hookSessionFilePath(stateDir, sessionID string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		dir = defaultHookStateDir()
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(sessionID)))
	return filepath.Join(dir, hex.EncodeToString(sum[:12])+".json")
}

func loadHookSessionState(stateDir, sessionID string) (proxy.SessionStateSnapshot, bool) {
	if strings.TrimSpace(sessionID) == "" {
		return proxy.SessionStateSnapshot{}, false
	}
	p := hookSessionFilePath(stateDir, sessionID)
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return proxy.SessionStateSnapshot{}, false
	}
	var snap proxy.SessionStateSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return proxy.SessionStateSnapshot{}, false
	}
	if !snap.UpdatedAt.IsZero() && time.Since(snap.UpdatedAt) > hookSessionTTL {
		_ = os.Remove(p)
		return proxy.SessionStateSnapshot{}, false
	}
	return snap, true
}

func saveHookSessionState(stateDir, sessionID string, snap proxy.SessionStateSnapshot) error {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	p := hookSessionFilePath(stateDir, sessionID)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	tmp := p + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	pruneExpiredHookSessions(dir)
	return nil
}

func pruneExpiredHookSessions(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= hookSessionMaxFiles {
		return
	}
	now := time.Now()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > hookSessionTTL {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
