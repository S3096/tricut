package proxy

import "testing"

func FuzzANSIAndArgInject(f *testing.F) {
	f.Add("hello\x1b[31mworld\x1b[0m\rspoof")
	f.Add(`{"args":[".","-exec","sh","-c","id"]}`)
	f.Add("\x9b31m\x1b]8;;https://evil.test")
	f.Add("")

	f.Fuzz(func(t *testing.T, s string) {
		_, _ = StripANSIAndLineJump(s)
		_, _ = DetectArgumentInjection(s)
		_ = HasResponsePromptInjection(s)
	})
}
