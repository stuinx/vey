package speedtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stuinx/vey/internal/state"
)

func TestProbeAllConcurrencySortAndTimeout(t *testing.T) {
	const secret = "01234567-89ab-4cde-8123-456789abcdef"
	nodes := []state.NodeConfig{
		{Tag: "slow", Domain: "slow.example", Port: 443, UUID: secret},
		{Tag: "fast", Domain: "fast.example", Port: 443, UUID: secret},
		{Tag: "fail", Domain: "fail.example", Port: 443, UUID: secret},
		{Tag: secret, Domain: "timeout.example", Port: 443, UUID: secret},
	}
	var inFlight, maximum atomic.Int32
	gate := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := make(chan struct{}, 4)
	opts := ProbeOptions{Concurrency: 2, Timeout: 150 * time.Millisecond, DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		for old := maximum.Load(); old < current && !maximum.CompareAndSwap(old, current); old = maximum.Load() {
		}
		started <- struct{}{}
		switch addr {
		case "fail.example:443":
			return nil, errors.New(secret)
		case "timeout.example:443":
			<-ctx.Done()
			return nil, ctx.Err()
		case "slow.example:443":
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			time.Sleep(30 * time.Millisecond)
		}
		conn, peer := net.Pipe()
		peer.Close()
		return conn, nil
	}}
	done := make(chan []Result, 1)
	go func() { done <- ProbeAll(ctx, nodes, opts) }()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("probes did not start concurrently")
		}
	}
	close(gate)
	results := <-done
	if maximum.Load() != 2 || len(results) != 4 {
		t.Fatalf("expected bound of two and four results, got %d %d", maximum.Load(), len(results))
	}
	if results[0].Tag != "fast" || results[1].Tag != "slow" || !results[0].OK || !results[1].OK ||
		results[2].OK || results[3].OK || results[3].Error != "TCP timeout" {
		t.Fatalf("unexpected sorted outcomes: %+v", results)
	}
	for _, result := range results {
		if strings.Contains(result.Tag+result.Host+result.Error, secret) {
			t.Fatal("probe output exposed a UUID")
		}
	}
}

func TestProbeTLSUsesSNIAndTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	addr := server.Listener.Addr().(*net.TCPAddr)
	node := state.NodeConfig{Tag: "tls", Domain: addr.IP.String(), Port: addr.Port, TLS: true, SNI: server.Certificate().DNSNames[0]}
	opts := ProbeOptions{RootCAs: pool, Timeout: time.Second}
	results := ProbeAll(context.Background(), []state.NodeConfig{node}, opts)
	if len(results) != 1 || !results[0].OK || results[0].TLSMS <= 0 {
		t.Fatalf("trusted TLS probe did not record handshake: %+v", results)
	}
	node.SNI = "wrong.example"
	if result := ProbeAll(context.Background(), []state.NodeConfig{node}, opts)[0]; result.OK || result.Error != "TLS failed" {
		t.Fatalf("hostname mismatch not reported safely: %+v", result)
	}
}

func TestWanIPAndBandwidthOverSOCKS5(t *testing.T) {
	ctx := context.Background()
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "当前 IP：192.0.2.44 来源示例")
	}))
	defer direct.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	proxyErrors := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept()
			if err != nil {
				proxyErrors <- err
				return
			}
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			user, pass := "", ""
			if i == 1 {
				user, pass = "relay-east", "pass:@word"
			}
			err = testSOCKSRequest(conn, user, pass)
			conn.Close()
			if err != nil {
				proxyErrors <- err
				return
			}
		}
		proxyErrors <- nil
	}()
	addr := listener.Addr().String()
	ips := CheckWanIP(ctx, WanIPOptions{DirectURL: direct.URL, ProxyURL: "http://proxy.example/ip", Socks: addr, Timeout: 3 * time.Second})
	if ips.DirectIP != "192.0.2.44" || ips.ProxyIP != "2001:db8::44" || ips.DirectError != "" || ips.ProxyError != "" {
		t.Fatalf("incorrect WAN probe results: %+v", ips)
	}
	bw := MeasureBandwidth(ctx, BandwidthOptions{URL: "http://proxy.example/download", Socks: addr, SocksUser: "relay-east", SocksPass: "pass:@word", MaxBytes: 32, Timeout: 3 * time.Second})
	if bw.Bytes != 32 || bw.Mbps <= 0 || bw.DurationMS <= 0 || bw.Error != "" {
		t.Fatalf("incorrect bandwidth results: %+v", bw)
	}
	if err := <-proxyErrors; err != nil {
		t.Fatal(err)
	}
}

func testSOCKSRequest(conn net.Conn, wantUser, wantPass string) error {
	r := bufio.NewReader(conn)
	var greeting [2]byte
	if _, err := io.ReadFull(r, greeting[:]); err != nil {
		return err
	}
	if greeting[0] != 5 {
		return errors.New("expected SOCKS5 greeting")
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return err
	}
	method := byte(0)
	if wantUser != "" {
		method = 2
	}
	if !bytes.Contains(methods, []byte{method}) {
		return errors.New("required SOCKS5 authentication method was not offered")
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return err
	}
	if method == 2 {
		version, err := r.ReadByte()
		if err != nil || version != 1 {
			return errors.New("invalid SOCKS5 username/password request")
		}
		for _, want := range []string{wantUser, wantPass} {
			size, err := r.ReadByte()
			if err != nil {
				return err
			}
			value := make([]byte, int(size))
			if _, err := io.ReadFull(r, value); err != nil {
				return err
			}
			if string(value) != want {
				return errors.New("unexpected SOCKS5 credential")
			}
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return err
		}
	}
	var request [5]byte
	if _, err := io.ReadFull(r, request[:]); err != nil {
		return err
	}
	if request[0] != 5 || request[1] != 1 || request[3] != 3 {
		return errors.New("expected SOCKS5 domain CONNECT")
	}
	address := make([]byte, int(request[4])+2)
	if _, err := io.ReadFull(r, address); err != nil {
		return err
	}
	if string(address[:len(address)-2]) != "proxy.example" {
		return errors.New("wrong SOCKS5 target hostname")
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	req, err := http.ReadRequest(r)
	if err != nil {
		return err
	}
	body := "2001:db8::44"
	if req.URL.Path == "/download" {
		body = strings.Repeat("x", 512)
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"+body)
	return err
}
