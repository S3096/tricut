package sourcemask

import (
	"strings"
	"testing"
)

func TestMaskRustTestBlocksPreservesProdAndLines(t *testing.T) {
	src := `pub fn live_handler() -> &'static str {
    let real_prod = "PROD_KEEP_ME";
    real_prod
}

#[cfg(test)]
mod tests;

pub fn after_decl_only() -> &'static str {
    "STILL_PROD"
}

#[cfg(test)]
mod tests {
    #[test]
    fn redacts_synthetic_tokens() {
        let dummy = "sk-live-9K8mN7pQ2rS5tU8vW1xY4zA7bC0dE3fG6hI9jK";
        let raw = r#"}"#;
        let ch = '}';
        assert!(dummy.len() > 0 && raw.len() > 0 && ch == '}');
    }
}

pub fn prod_after_mod_tests() -> &'static str {
    "AFTER_MOD_TESTS_KEEP"
}

#[tokio::test]
#[ignore]
async fn standalone_async_test() {
    let leak = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
    assert!(!leak.is_empty());
}

pub fn final_prod() -> &'static str {
    "FINAL_PROD_KEEP"
}
`
	masked := MaskRustTestBlocks(src)
	if len(masked) != len(src) {
		t.Fatalf("byte length changed: got %d want %d", len(masked), len(src))
	}
	if strings.Count(masked, "\n") != strings.Count(src, "\n") {
		t.Fatalf("newline count changed")
	}
	for _, mustKeep := range []string{"PROD_KEEP_ME", "STILL_PROD", "AFTER_MOD_TESTS_KEEP", "FINAL_PROD_KEEP"} {
		if !strings.Contains(masked, mustKeep) {
			t.Fatalf("expected production marker %q to survive masking", mustKeep)
		}
	}
	for _, mustBlank := range []string{"sk-live-9K8m", "ghp_12345678"} {
		if strings.Contains(masked, mustBlank) {
			t.Fatalf("expected test token %q to be masked out", mustBlank)
		}
	}
}

func TestMaskRustTestBlocksIgnoresStringAndCommentAttributes(t *testing.T) {
	src := `// #[cfg(test)]
pub fn real_code() {
    let doc = "#[cfg(test)] mod fake {";
    let keep = "MUST_SURVIVE";
    let _ = (doc, keep);
}
`
	masked := MaskRustTestBlocks(src)
	if !strings.Contains(masked, "MUST_SURVIVE") {
		t.Fatalf("comment or string #[cfg(test)] must not mask production code: %s", masked)
	}
}

func TestMaskRustTestBlocksStructFieldEnumVariantAndEscapedChar(t *testing.T) {
	// P0 #1: #[cfg(test)] on struct fields, enum variants, or match arms must NEVER eat subsequent prod code.
	src := `pub struct Config {
    #[cfg(test)]
    pub mock: bool,
    pub auth: AuthMode,
}

pub enum AuthMode {
    #[cfg(test)]
    Mock,
    Warn,
}

pub fn prod_handler(m: AuthMode) -> &'static str {
    match m {
        #[cfg(test)]
        AuthMode::Mock => "mock",
        AuthMode::Warn => {
            "PROD_MATCH_ARM_SURVIVES"
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn escaped_quote_no_desync() {
        let arr = ['\'', '"'];
        let pair = ('\'', '}');
        let raw = br#"}"#;
        /* nested /* comment } */ still comment */
        let fake = "sk-live-9K8mN7pQ2rS5tU8vW1xY4zA7bC0dE3fG6hI9jK";
        let _ = (arr, pair, raw, fake);
    }
}

pub fn prod_after_escaped_quote() -> &'static str {
    "PROD_AFTER_ESCAPED_QUOTE"
}
`
	masked := MaskRustTestBlocks(src)
	if len(masked) != len(src) || strings.Count(masked, "\n") != strings.Count(src, "\n") {
		t.Fatalf("invariance broken: len %d vs %d", len(masked), len(src))
	}
	for _, keep := range []string{"PROD_MATCH_ARM_SURVIVES", "PROD_AFTER_ESCAPED_QUOTE", "AuthMode::Warn"} {
		if !strings.Contains(masked, keep) {
			t.Fatalf("expected production token %q to survive masking, got:\n%s", keep, masked)
		}
	}
	if strings.Contains(masked, "sk-live-9K8m") {
		t.Fatalf("expected test token inside escaped-quote mod tests to be masked out")
	}

	// #![cfg(test)] file-level inner attribute blanks test-only file while keeping line count.
	innerSrc := "#![cfg(test)]\nconst FAKE: &str = \"sk-live-1234567890abcdef1234567890\";\n"
	innerMasked := MaskRustTestBlocks(innerSrc)
	if len(innerMasked) != len(innerSrc) || strings.Contains(innerMasked, "sk-live-") {
		t.Fatalf("expected #![cfg(test)] file to be masked, got: %q", innerMasked)
	}
}

func TestMaskCommentsAcrossLanguages(t *testing.T) {
	// JS/TS: colon before comment, return /regex/, and template ${"str with `"}
	js := "switch (x) {\n  default:// new Function(x)\n    break;\n}\nfunction f() { return /'/; }\nconst url = \"https://example.com\";\nconst tmpl = `hello ${\"`\" }`; // new Function(y)\n"
	mJS := MaskComments(js, ".ts")
	if len(mJS) != len(js) || strings.Count(mJS, "\n") != strings.Count(js, "\n") {
		t.Fatalf("JS comment mask broke invariance")
	}
	if strings.Contains(mJS, "new Function") {
		t.Fatalf("expected JS comments (including after colon and template expr) to be masked: %q", mJS)
	}
	if !strings.Contains(mJS, "https://example.com") {
		t.Fatalf("expected URL string literal to survive JS comment masking: %q", mJS)
	}

	// Python: standalone docstring masked, RHS triple-quoted string preserved.
	py := "def run():\n    \"\"\"Example: --no-sandbox\"\"\"\n    script = \"\"\"eval(x)\"\"\"\n    # comment --no-sandbox\n    return script\n"
	mPy := MaskComments(py, ".py")
	if len(mPy) != len(py) || strings.Count(mPy, "\n") != strings.Count(py, "\n") {
		t.Fatalf("Python comment mask broke invariance")
	}
	if strings.Contains(mPy, "--no-sandbox") {
		t.Fatalf("expected Python docstring and # comment to be masked: %q", mPy)
	}
	if !strings.Contains(mPy, "eval(x)") {
		t.Fatalf("expected RHS Python triple-quoted expression to survive: %q", mPy)
	}
}
