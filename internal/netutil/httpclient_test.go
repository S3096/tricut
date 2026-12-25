package netutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnterpriseHTTPClientAndCustomCABundle(t *testing.T) {
	// Generate a real self-signed enterprise root CA PEM in memory using Go stdlib.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tricut Test Enterprise Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "corp-root-ca.pem")
	if err := os.WriteFile(caFile, pemData, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TRICUT_CA_BUNDLE", caFile)
	t.Setenv("HTTPS_PROXY", "http://proxy.corp.local:8080")

	if got := CustomCABundlePath(); got != caFile {
		t.Fatalf("expected CA path %q, got %q", caFile, got)
	}
	n, err := ValidateCABundle(caFile)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 valid cert from ValidateCABundle, got n=%d err=%v", n, err)
	}
	if sum := ProxyEnvSummary(); !strings.Contains(sum, "HTTPS_PROXY=set") {
		t.Fatalf("expected HTTPS_PROXY=set in ProxyEnvSummary, got %q", sum)
	}

	client := NewHTTPClient(5 * time.Second)
	if client == nil || client.Timeout != 5*time.Second || client.Transport == nil {
		t.Fatalf("expected configured enterprise HTTP client, got %+v", client)
	}

	// Bad PEM file must return an error cleanly.
	badFile := filepath.Join(tmp, "bad.pem")
	_ = os.WriteFile(badFile, []byte("not-a-cert"), 0o600)
	if _, err := ValidateCABundle(badFile); err == nil {
		t.Fatalf("expected error on invalid PEM bundle")
	}
}
