package remediate

import (
	"fmt"
	"path/filepath"
	"strings"
)

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

// BuildUnifiedDiff computes a compact unified diff between before and after file contents
// with up to 2 lines of surrounding context, plus exact line addition/deletion counts.
func BuildUnifiedDiff(path, before, after string) (string, int, int) {
	a := splitLines(before)
	b := splitLines(after)

	ops := computeLineDiff(a, b)
	added, removed := 0, 0
	for _, op := range ops {
		if op.kind == '+' {
			added++
		} else if op.kind == '-' {
			removed++
		}
	}
	if added == 0 && removed == 0 {
		return "", 0, 0
	}

	// Mark lines within 2 context lines of any change.
	keep := make([]bool, len(ops))
	for i, op := range ops {
		if op.kind != ' ' {
			lo := i - 2
			if lo < 0 {
				lo = 0
			}
			hi := i + 2
			if hi >= len(ops) {
				hi = len(ops) - 1
			}
			for j := lo; j <= hi; j++ {
				keep[j] = true
			}
		}
	}

	base := filepath.Base(path)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("--- a/%s\n+++ b/%s\n", base, base))

	// Emit compact hunks (cap at 80 diff lines for clean UI readability).
	emitted := 0
	const maxDiffLines = 80
	inHunk := false
	lineA, lineB := 1, 1

	for i, op := range ops {
		if keep[i] {
			if !inHunk {
				sb.WriteString(fmt.Sprintf("@@ -%d +%d @@\n", lineA, lineB))
				inHunk = true
			}
			if emitted < maxDiffLines {
				sb.WriteByte(op.kind)
				sb.WriteString(op.line)
				sb.WriteByte('\n')
				emitted++
			}
		} else {
			inHunk = false
		}
		if op.kind != '+' {
			lineA++
		}
		if op.kind != '-' {
			lineB++
		}
	}
	if emitted >= maxDiffLines {
		sb.WriteString("... (truncated)\n")
	}
	return strings.TrimRight(sb.String(), "\n"), added, removed
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func computeLineDiff(a, b []string) []diffOp {
	// Trim common prefix and suffix to keep LCS fast on large configs.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	var ops []diffOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: ' ', line: a[i]})
	}

	ma := a[prefix : len(a)-suffix]
	mb := b[prefix : len(b)-suffix]

	// Fallback to simple delete+insert if middle section is huge (>400x400).
	if len(ma)*len(mb) > 160000 {
		for _, l := range ma {
			ops = append(ops, diffOp{kind: '-', line: l})
		}
		for _, l := range mb {
			ops = append(ops, diffOp{kind: '+', line: l})
		}
	} else {
		m, n := len(ma), len(mb)
		dp := make([][]int, m+1)
		for i := range dp {
			dp[i] = make([]int, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if ma[i] == mb[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m && j < n {
			if ma[i] == mb[j] {
				ops = append(ops, diffOp{kind: ' ', line: ma[i]})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				ops = append(ops, diffOp{kind: '-', line: ma[i]})
				i++
			} else {
				ops = append(ops, diffOp{kind: '+', line: mb[j]})
				j++
			}
		}
		for ; i < m; i++ {
			ops = append(ops, diffOp{kind: '-', line: ma[i]})
		}
		for ; j < n; j++ {
			ops = append(ops, diffOp{kind: '+', line: mb[j]})
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: ' ', line: a[i]})
	}
	return ops
}
