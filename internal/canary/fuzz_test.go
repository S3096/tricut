package canary

import "testing"

func FuzzCanaryDetect(f *testing.F) {
	f.Add("sk-tricut-canary-0123456789abcdef01234567", "sk-tricut-canary-aaaaaaaaaaaaaaaaaaaaaaaa")
	f.Add("benign text without any token", "")
	f.Add("ghp_tricutcanary1234567890abcdef12", "custom-canary-secret-12345")
	f.Add("AKIA_TRICUT_CANARY_ABCDEFGHIJKL", "short")

	f.Fuzz(func(t *testing.T, text, reg string) {
		var vals []string
		if reg != "" {
			vals = []string{reg}
		}
		_, _ = Detect(text, vals)
	})
}
