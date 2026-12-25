package i18n

import "testing"

func TestResolvePickAndSeverityLabels(t *testing.T) {
	if Resolve("zh") != LangZH || Resolve("CN") != LangZH || Resolve("chinese") != LangZH || Resolve("en") != LangEN {
		t.Fatalf("unexpected explicit flag resolution")
	}

	t.Setenv("TRICUT_LANG", "zh-CN")
	if Resolve("") != LangZH {
		t.Fatalf("expected TRICUT_LANG=zh-CN to resolve to zh")
	}

	t.Setenv("TRICUT_LANG", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	if Resolve("") != LangEN {
		t.Fatalf("expected empty flag & TRICUT_LANG to default to en even on zh OS locale")
	}

	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "")
	if Resolve("") != LangEN {
		t.Fatalf("expected LC_ALL=en_US.UTF-8 to resolve to en")
	}

	if Pick(LangZH, "en", "中文") != "中文" || Pick(LangZH, "en", "  ") != "en" || Pick(LangEN, "en", "中文") != "en" {
		t.Fatalf("unexpected Pick behavior")
	}

	sevs := map[string]string{
		"critical": "严重",
		"high":     "高危",
		"medium":   "中危",
		"low":      "低危",
		"info":     "提示",
	}
	for k, want := range sevs {
		if got := SeverityLabel(LangZH, k); got != want {
			t.Fatalf("SeverityLabel(zh, %s)=%q want %q", k, got, want)
		}
		if got := SeverityLabel(LangEN, k); got == "" {
			t.Fatalf("empty EN severity label for %s", k)
		}
	}
}
