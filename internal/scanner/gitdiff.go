package scanner

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var reSafeGitRef = regexp.MustCompile(`^[A-Za-z0-9._/~^@:\-]+$`)

// ResolveGitChangedFiles returns the set of canonical absolute file paths modified in either
// the Git index (--staged) or since a base ref (--since <ref>). Strictly read-only & argument-safe.
func ResolveGitChangedFiles(repoDir string, staged bool, sinceRef string) (map[string]bool, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	realRepo := absRepo
	if eval, eerr := filepath.EvalSymlinks(absRepo); eerr == nil {
		realRepo = eval
	}

	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.sshCommand=false",
		"-c", "diff.external=",
		"-c", "protocol.ext.allow=never",
		"-C", absRepo, "diff", "--name-only", "--diff-filter=ACMR",
	}
	if staged {
		args = append(args, "--cached")
	} else {
		ref := strings.TrimSpace(sinceRef)
		if ref == "" || strings.HasPrefix(ref, "-") || !reSafeGitRef.MatchString(ref) {
			return nil, fmt.Errorf("unsafe or invalid git ref %q for --since", sinceRef)
		}
		args = append(args, ref+"...HEAD")
	}

	cmd := exec.Command("git", args...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		// Fallback for single-branch / shallow repos where A...HEAD fails: try direct `git diff --name-only <ref> HEAD`
		if !staged {
			fb := exec.Command("git",
				"-c", "core.hooksPath=/dev/null",
				"-c", "core.fsmonitor=false",
				"-c", "core.sshCommand=false",
				"-c", "diff.external=",
				"-c", "protocol.ext.allow=never",
				"-C", absRepo, "diff", "--name-only", "--diff-filter=ACMR", strings.TrimSpace(sinceRef), "HEAD",
			)
			fb.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
			out.Reset()
			errBuf.Reset()
			fb.Stdout = &out
			fb.Stderr = &errBuf
			if fbErr := fb.Run(); fbErr != nil {
				return nil, fmt.Errorf("git diff failed in %s: %v (%s)", absRepo, fbErr, strings.TrimSpace(errBuf.String()))
			}
		} else {
			return nil, fmt.Errorf("git diff --cached failed in %s: %v (%s)", absRepo, err, strings.TrimSpace(errBuf.String()))
		}
	}

	changed := make(map[string]bool)
	for _, line := range strings.Split(out.String(), "\n") {
		rel := strings.TrimSpace(line)
		if rel == "" {
			continue
		}
		p1 := filepath.Clean(filepath.Join(absRepo, filepath.FromSlash(rel)))
		changed[p1] = true
		p2 := filepath.Clean(filepath.Join(realRepo, filepath.FromSlash(rel)))
		changed[p2] = true
	}
	return changed, nil
}

func filterAssetsByChangedFiles(assets []model.Asset, changed map[string]bool) []model.Asset {
	if len(changed) == 0 {
		return nil
	}
	var kept []model.Asset
	nonAgentKept := 0
	for _, a := range assets {
		if a.Kind == model.AssetAgent {
			continue
		}
		clean := filepath.Clean(a.Path)
		eval := clean
		if ev, err := filepath.EvalSymlinks(clean); err == nil {
			eval = filepath.Clean(ev)
		}
		if changed[clean] || changed[eval] {
			kept = append(kept, a)
			nonAgentKept++
		}
	}
	if nonAgentKept == 0 {
		return nil
	}
	// Preserve logical Workspace Agent host nodes so graph linking still connects changed assets.
	var out []model.Asset
	for _, a := range assets {
		if a.Kind == model.AssetAgent {
			out = append(out, a)
		}
	}
	return append(out, kept...)
}
