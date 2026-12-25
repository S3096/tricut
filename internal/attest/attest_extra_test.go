package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestVerify_ErrorPathsAndEdgeCases(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Sign(Statement{}, ed25519.PrivateKey("short")); err == nil {
		t.Fatalf("expected error on short private key")
	}
	if _, err := Verify(DSSEEnvelope{}, ed25519.PublicKey("short")); err == nil {
		t.Fatalf("expected error on short public key")
	}
	if _, err := Verify(DSSEEnvelope{PayloadType: "text/plain"}, pub); err == nil {
		t.Fatalf("expected error on wrong payloadType")
	}
	if _, err := Verify(DSSEEnvelope{PayloadType: DSSEPayloadType}, pub); err == nil {
		t.Fatalf("expected error on 0 signatures")
	}
	if _, err := Verify(DSSEEnvelope{PayloadType: DSSEPayloadType, Payload: "!!!bad-b64!!!", Signatures: []DSSESignature{{Sig: "AA"}}}, pub); err == nil {
		t.Fatalf("expected error on invalid base64 payload")
	}
	// Sign a statement with zero subjects -> Verify must reject empty subjects.
	emptySub := Statement{Type: StatementType, PredicateType: PredicateType}
	env, err := Sign(emptySub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, pub); err == nil {
		t.Fatalf("expected error on zero-subject statement")
	}
	// Sign wrong statement type -> Verify must reject.
	badType := Statement{Type: "https://wrong", PredicateType: PredicateType, Subject: []Subject{{Name: "a"}}}
	env2, _ := Sign(badType, priv)
	if _, err := Verify(env2, pub); err == nil {
		t.Fatalf("expected error on wrong statement type")
	}
	// Non-JSON payload signed with valid key -> reject.
	raw := []byte("not-json")
	sig := ed25519.Sign(priv, dssePAE(DSSEPayloadType, raw))
	badJSONEnv := DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(raw),
		Signatures:  []DSSESignature{{KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	if _, err := Verify(badJSONEnv, pub); err == nil {
		t.Fatalf("expected error on non-JSON signed payload")
	}
	if _, err := ReadEnvelope("/nonexistent-tricut-attest-file.json"); err == nil {
		t.Fatalf("expected error reading nonexistent envelope")
	}
}
