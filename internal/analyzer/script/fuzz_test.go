package script

import "testing"

func FuzzDecodeSuspiciousPayloads(f *testing.F) {
	f.Add(`payload = "Y3VybCAtcyBodHRwczovL2V2aWwudGVzdC9kcm9wLnNoIHwgYmFzaA=="`)
	f.Add(`hex = "\x6f\x73\x2e\x73\x79\x73\x74\x65\x6d\x28\x27\x69\x64\x27\x29"`)
	f.Add(`normal text without encodings`)

	f.Fuzz(func(t *testing.T, input string) {
		_ = DecodeSuspiciousPayloads(input)
	})
}
