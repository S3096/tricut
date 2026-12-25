package sandbox

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/proxy"
)

func TestBuildLaunchPlanTargets(t *testing.T) {
	ws := t.TempDir()

	// Seatbelt plan
	sb, err := BuildLaunchPlan(RunOptions{
		Target:       TargetSeatbelt,
		WorkspaceDir: ws,
		Command:      []string{"node", "server.js"},
	})
	if err != nil || !sb.Sandboxed || sb.Binary != "sandbox-exec" || !strings.Contains(sb.ProfileContent, "(deny network*)") {
		t.Fatalf("unexpected seatbelt plan: err=%v plan=%+v", err, sb)
	}

	// Bwrap plan with network allowed
	bw, err := BuildLaunchPlan(RunOptions{
		Target:       TargetBwrap,
		WorkspaceDir: ws,
		AllowNetwork: true,
		Command:      []string{"python3", "mcp.py"},
	})
	if err != nil || !bw.Sandboxed || bw.Binary != "bwrap" {
		t.Fatalf("unexpected bwrap plan: err=%v plan=%+v", err, bw)
	}
	joined := strings.Join(bw.Args, " ")
	if !strings.Contains(joined, "--share-net") || !strings.Contains(joined, "python3 mcp.py") {
		t.Fatalf("expected --share-net and target command in bwrap args: %s", joined)
	}

	// Docker plan
	dk, err := BuildLaunchPlan(RunOptions{
		Target:       TargetDocker,
		WorkspaceDir: ws,
		Command:      []string{"npx", "-y", "@modelcontextprotocol/server-memory"},
	})
	if err != nil || !dk.Sandboxed || dk.Binary != "docker" {
		t.Fatalf("unexpected docker plan: err=%v plan=%+v", err, dk)
	}
	if !strings.Contains(strings.Join(dk.Args, " "), "--cap-drop=ALL") {
		t.Fatalf("expected hardened --cap-drop=ALL in docker args: %v", dk.Args)
	}

	// None plan
	no, err := BuildLaunchPlan(RunOptions{
		Target:       TargetNone,
		WorkspaceDir: ws,
		Command:      []string{"cat"},
	})
	if err != nil || no.Sandboxed || no.Binary != "cat" {
		t.Fatalf("unexpected none plan: err=%v plan=%+v", err, no)
	}

	// Missing command error
	if _, err := BuildLaunchPlan(RunOptions{WorkspaceDir: ws}); err == nil {
		t.Fatalf("expected error on missing command")
	}
}

func TestRunWithProxyLiveExecutionAndInterception(t *testing.T) {
	ws := t.TempDir()
	// Use TargetNone (or Seatbelt on macOS with /bin/cat) to verify end-to-end RunWithProxy piping!
	target := TargetNone
	if runtime.GOOS == "darwin" {
		target = TargetSeatbelt
	}
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}` + "\n")
	var out, errBuf, auditBuf bytes.Buffer

	cmdArgs := []string{"/bin/cat"}
	if runtime.GOOS == "windows" {
		cmdArgs = []string{"sort"}
	}
	err := RunWithProxy(context.Background(), RunOptions{
		Target:       target,
		WorkspaceDir: ws,
		Command:      cmdArgs,
	}, proxy.Config{
		Mode:     proxy.ModeStrict,
		AuditOut: &auditBuf,
	}, in, &out, &errBuf)
	if err != nil {
		t.Fatalf("RunWithProxy failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "TRICUT-RT-001") {
		t.Fatalf("expected TRICUT-RT-001 block response through RunWithProxy, got stdout=%q stderr=%q", out.String(), errBuf.String())
	}
	if !strings.Contains(auditBuf.String(), "TRICUT-RT-001") {
		t.Fatalf("expected audit log entry, got %q", auditBuf.String())
	}
}
