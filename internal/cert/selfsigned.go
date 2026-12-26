package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"time"
)

func GenerateSelfSigned(ips []net.IP, dnsNames []string) (chainPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	serial.Add(serial, big.NewInt(1))

	now := time.Now()
	leaf := x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	seenIPs := make(map[string]bool)
	addIP := func(ip net.IP) {
		if ip.To16() == nil || seenIPs[ip.String()] {
			return
		}
		seenIPs[ip.String()] = true
		leaf.IPAddresses = append(leaf.IPAddresses, ip)
	}
	for _, ip := range ips {
		addIP(ip)
		if leaf.Subject.CommonName == "" && ip.To4() != nil && !ip.IsLoopback() {
			leaf.Subject = pkix.Name{CommonName: ip.String()}
		}
	}
	seenNames := make(map[string]bool)
	addName := func(name string) {
		name = strings.TrimSuffix(strings.TrimSpace(name), ".")
		canonical := strings.ToLower(name)
		if canonical != "" && !seenNames[canonical] {
			seenNames[canonical] = true
			leaf.DNSNames = append(leaf.DNSNames, name)
		}
	}
	for _, name := range dnsNames {
		addName(name)
	}
	if leaf.Subject.CommonName == "" {
		switch {
		case len(leaf.IPAddresses) != 0:
			leaf.Subject.CommonName = leaf.IPAddresses[0].String()
		case len(leaf.DNSNames) != 0:
			leaf.Subject.CommonName = leaf.DNSNames[0]
		default:
			leaf.Subject.CommonName = "localhost"
		}
	}
	addIP(net.IPv4(127, 0, 0, 1))
	addIP(net.IPv6loopback)
	addName("localhost")

	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func LocalInterfaceIPs() []net.IP {
	addrs, _ := net.InterfaceAddrs()
	var ips []net.IP
	seen := make(map[string]bool)
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.IsGlobalUnicast() && !seen[ip.String()] {
			seen[ip.String()] = true
			ips = append(ips, ip)
		}
	}
	return ips
}
