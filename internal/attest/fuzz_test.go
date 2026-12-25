package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func FuzzAttestVerify(f *testing.F) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Add(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"abc","sig":"AAAA"}]}`)
	f.Add(`not-json`)
	f.Add(`{}`)

	f.Fuzz(func(t *testing.T, raw string) {
		var env DSSEEnvelope
		if json.Unmarshal([]byte(raw), &env) == nil {
			_, _ = Verify(env, pub)
		}
	})
}
