package i18n

import "testing"

func TestCJKDisplayWidthAndPadRight(t *testing.T) {
	if got := DisplayWidth("hello"); got != 5 {
		t.Fatalf("expected width 5, got %d", got)
	}
	if got := DisplayWidth("安全测试"); got != 8 {
		t.Fatalf("expected CJK width 8, got %d", got)
	}
	if got := DisplayWidth("AI安全"); got != 6 {
		t.Fatalf("expected mixed width 6, got %d", got)
	}
	padded := PadRight("安全", 8)
	if DisplayWidth(padded) != 8 {
		t.Fatalf("expected padded width 8, got %d (%q)", DisplayWidth(padded), padded)
	}
	trunc := TruncateWidth("非常长的中文标题测试字符串", 10)
	if DisplayWidth(trunc) > 10 {
		t.Fatalf("expected truncated width <= 10, got %d (%q)", DisplayWidth(trunc), trunc)
	}
}
