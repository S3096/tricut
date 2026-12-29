package sourcemask

import (
	"strings"
	"testing"
)

func FuzzMaskRustTestBlocks(f *testing.F) {
	f.Add("#[cfg(test)]\nmod tests { fn t() { let c = '\\''; let r = r#\"}\"#; } }\npub fn live() {}")
	f.Add("pub struct S { #[cfg(test)] pub a: bool, pub b: i32 }\npub fn f() {}")
	f.Add("#![cfg(test)]\nfn a() {}")
	f.Add("/* nested /* */ */ #[test] fn x() { let s = \"#[cfg(test)]\"; }")
	f.Fuzz(func(t *testing.T, s string) {
		out := MaskRustTestBlocks(s)
		if len(out) != len(s) {
			t.Fatalf("byte length mismatch: got %d want %d", len(out), len(s))
		}
		if strings.Count(out, "\n") != strings.Count(s, "\n") {
			t.Fatalf("newline count mismatch")
		}
	})
}

func FuzzMaskComments(f *testing.F) {
	f.Add("default:// comment\nconst a = `${\"`\"}`; // c\n", ".ts")
	f.Add("def f():\n    \"\"\"doc\"\"\"\n    x = \"\"\"val\"\"\"\n    # c\n", ".py")
	f.Add("fn main() { let c = '\\''; /* /* nested */ */ // line\n }", ".rs")
	f.Add("package p\nvar s = `raw // not comment` // real\n", ".go")
	f.Fuzz(func(t *testing.T, s, ext string) {
		switch ext {
		case ".rs", ".go", ".ts", ".py", ".yaml":
		default:
			ext = ".ts"
		}
		out := MaskComments(s, ext)
		if len(out) != len(s) {
			t.Fatalf("byte length mismatch for %s: got %d want %d", ext, len(out), len(s))
		}
		if strings.Count(out, "\n") != strings.Count(s, "\n") {
			t.Fatalf("newline count mismatch for %s", ext)
		}
	})
}
