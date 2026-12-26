package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestGenerateSelfSigned(t *testing.T) {
	chain, key, err := GenerateSelfSigned(
		[]net.IP{net.IPv6loopback, net.ParseIP("10.0.0.240"), net.IPv4(10, 0, 0, 240), net.IPv4(127, 0, 0, 1)},
		[]string{"gateway.example", "Gateway.Example.", "localhost", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if public, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P256() {
		t.Fatal("expected P-256 public key")
	}
	if leaf.Subject.CommonName != "10.0.0.240" || !leaf.BasicConstraintsValid || leaf.IsCA ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Fatal("wrong subject or key usage")
	}
	if len(leaf.IPAddresses) != 3 || len(leaf.DNSNames) != 2 {
		t.Fatal("SANs were not deduplicated")
	}
	for _, name := range []string{"10.0.0.240", "127.0.0.1", "::1", "localhost", "gateway.example"} {
		if err := leaf.VerifyHostname(name); err != nil {
			t.Fatalf("missing SAN %s: %v", name, err)
		}
	}
	if delta := time.Until(leaf.NotAfter.AddDate(-10, 0, 0)); delta < -time.Minute || delta > time.Minute {
		t.Fatalf("wrong expiration: %v", leaf.NotAfter)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "10.0.0.240"}); err != nil {
		t.Fatalf("cannot verify the self-signed certificate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "fullchain.pem")
	if err := os.WriteFile(path, chain, 0644); err != nil {
		t.Fatal(err)
	}
	info, err := ReadLeaf(path)
	if err != nil || info.Subject != "CN=10.0.0.240" || !slices.Contains(info.DNSNames, "localhost") {
		t.Fatalf("wrong leaf metadata: %v", err)
	}
}

func TestSelfSignedCommonNameFallback(t *testing.T) {
	for _, tc := range []struct {
		ip    net.IP
		names []string
		want  string
	}{
		{nil, nil, "localhost"},
		{nil, []string{"gateway.example"}, "gateway.example"},
		{net.ParseIP("2001:db8::4"), []string{"gateway.example"}, "2001:db8::4"},
	} {
		chain, key, err := GenerateSelfSigned([]net.IP{tc.ip}, tc.names)
		if err != nil {
			t.Fatal(err)
		}
		info, err := inspectPair(chain, key)
		if err != nil || info.Subject != "CN="+tc.want {
			t.Fatalf("expected fallback common name %q: %v", tc.want, err)
		}
	}
}
