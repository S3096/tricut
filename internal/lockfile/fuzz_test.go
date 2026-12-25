package lockfile

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func FuzzLockfileReadAndVerify(f *testing.F) {
	f.Add([]byte(`{"version":"1.0","entries":[],"signature":{"algorithm":"ed25519","sig":"AAAA"}}`))
	f.Add([]byte(`{invalid`))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)

	f.Fuzz(func(t *testing.T, data []byte) {
		var lf Lockfile
		if err := json.Unmarshal(data, &lf); err != nil {
			return
		}
		_ = VerifySignature(lf, pub)
	})
}
