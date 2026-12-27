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
	hookTmpOrphanTTL    = 5 * time.Minute
)

func defaultHookStateDir() string {
	if envDir := strings.TrimSpace(os.Getenv("TRICUT_HOOK_STATE_DIR")); envDir != "" {
		return envDir
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(cacheDir) == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || strings.TrimSpace(home) == "" {
			return defaultTempHookStateDir()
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
	var snap proxy.SessionStateSnapshot
	var ok bool
	_ = withFileLock(p+".lock", func() error {
		snap, ok = readHookSessionFileUnlocked(p)
		return nil
	})
	return snap, ok
}

func readHookSessionFileUnlocked(p string) (proxy.SessionStateSnapshot, bool) {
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
	return withFileLock(p+".lock", func() error {
		merged := snap
		if existing, ok := readHookSessionFileUnlocked(p); ok {
			merged = proxy.MergeSessionStates(existing, snap)
		}
		b, err := json.Marshal(merged)
		if err != nil {
			return err
		}
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		tmp := p + "." + hex.EncodeToString(rnd[:]) + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, werr := f.Write(b); werr != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return werr
		}
		if cerr := f.Close(); cerr != nil {
			_ = os.Remove(tmp)
			return cerr
		}
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		pruneExpiredHookSessions(dir)
		return nil
	})
}

func pruneExpiredHookSessions(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now()
	pruneJSON := len(entries) > hookSessionMaxFiles
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") {
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > hookTmpOrphanTTL {
				_ = os.Remove(filepath.Join(dir, name))
			}
			continue
		}
		if pruneJSON && (strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".json.lock")) {
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > hookSessionTTL {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}
}
