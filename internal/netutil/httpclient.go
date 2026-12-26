package netutil

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// NewHTTPClient returns an enterprise-ready *http.Client that honors standard proxy environment
// variables (HTTP_PROXY, HTTPS_PROXY, NO_PROXY) and optionally loads custom enterprise root CAs
// from TRICUT_CA_BUNDLE or SSL_CERT_FILE (zero external dependencies, pure Go stdlib).
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   minDur(timeout, 10*time.Second),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   minDur(timeout, 10*time.Second),
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
	}
	if pool, _, err := loadEnterpriseCertPool(); err == nil && pool != nil {
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

// NewStreamingHTTPClient returns an enterprise *http.Client suitable for long-lived SSE/streaming
// responses: it caps ResponseHeaderTimeout without aborting active response streams mid-flight.
func NewStreamingHTTPClient(responseHeaderTimeout time.Duration) *http.Client {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 30 * time.Second
	}
	base := NewHTTPClient(responseHeaderTimeout)
	if tr, ok := base.Transport.(*http.Transport); ok {
		tr.ResponseHeaderTimeout = responseHeaderTimeout
	}
	base.Timeout = 0
	return base
}

// CustomCABundlePath returns the active custom CA bundle path configured via environment variables.
func CustomCABundlePath() string {
	for _, key := range []string{"TRICUT_CA_BUNDLE", "SSL_CERT_FILE"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

// ValidateCABundle parses a PEM CA bundle file and returns the number of valid X.509 certificates loaded.
func ValidateCABundle(path string) (int, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return 0, nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read CA bundle %q: %w", path, err)
	}
	count := strings.Count(string(pemBytes), "BEGIN CERTIFICATE")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return 0, fmt.Errorf("CA bundle %q contains no valid PEM certificates", path)
	}
	if count == 0 {
		count = 1
	}
	return count, nil
}

// ProxyEnvSummary returns a concise summary of configured corporate proxy environment variables.
func ProxyEnvSummary() string {
	var parts []string
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			parts = append(parts, k+"=set")
		}
	}
	if len(parts) == 0 {
		return "direct (no HTTP_PROXY/HTTPS_PROXY)"
	}
	return strings.Join(parts, ", ")
}

func loadEnterpriseCertPool() (*x509.CertPool, int, error) {
	caPath := CustomCABundlePath()
	if caPath == "" {
		return nil, 0, nil
	}
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, 0, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, 0, fmt.Errorf("no valid PEM certificates in %s", caPath)
	}
	return pool, strings.Count(string(pemBytes), "BEGIN CERTIFICATE"), nil
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
