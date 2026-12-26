package speedtest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	ProbeSocksAddr = "127.0.0.1:10809"
	ProbeSocksPass = "vey-probe"
)

type WanIPOptions struct {
	DirectURL, ProxyURL, Socks string
	Timeout                    time.Duration
}

type WanIPResult struct {
	DirectIP    string `json:"directIp,omitempty"`
	ProxyIP     string `json:"proxyIp,omitempty"`
	DirectError string `json:"directError,omitempty"`
	ProxyError  string `json:"proxyError,omitempty"`
}

type BandwidthOptions struct {
	SocksUser, SocksPass string
	URL, Socks           string
	MaxBytes             int64
	Timeout              time.Duration
}

type BandwidthResult struct {
	Tag        string  `json:"tag,omitempty"`
	Bytes      int64   `json:"bytes"`
	DurationMS float64 `json:"durationMs"`
	Mbps       float64 `json:"mbps"`
	Error      string  `json:"error,omitempty"`
}

func CheckWanIP(ctx context.Context, opts WanIPOptions) WanIPResult {
	if opts.DirectURL == "" {
		opts.DirectURL = "https://myip.ipip.net"
	}
	if opts.ProxyURL == "" {
		opts.ProxyURL = "https://api.ipify.org"
	}
	if opts.Socks == "" {
		opts.Socks = "127.0.0.1:10808"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	var result WanIPResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		result.DirectIP, result.DirectError = wanIP(ctx, opts.DirectURL, "", opts.Timeout)
	}()
	go func() {
		defer wg.Done()
		result.ProxyIP, result.ProxyError = wanIP(ctx, opts.ProxyURL, opts.Socks, opts.Timeout)
	}()
	wg.Wait()
	return result
}

func wanIP(ctx context.Context, address, socks string, timeout time.Duration) (string, string) {
	body, err := probeDownload(ctx, address, socks, "", "", timeout)
	if err != nil {
		return "", err.Error()
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, 4097))
	if err != nil || len(data) > 4096 {
		return "", "cannot read IP probe response"
	}
	for _, field := range strings.Fields(strings.ReplaceAll(string(data), "：", " ")) {
		if addr, err := netip.ParseAddr(field); err == nil && addr.Zone() == "" {
			return addr.String(), ""
		}
	}
	return "", "IP probe returned no IP address"
}

func MeasureBandwidth(ctx context.Context, opts BandwidthOptions) BandwidthResult {
	if opts.URL == "" {
		opts.URL = "https://speed.cloudflare.com/__down?bytes=2097152"
	}
	if opts.Socks == "" {
		opts.Socks = "127.0.0.1:10808"
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 2 << 20
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	start := time.Now()
	body, err := probeDownload(ctx, opts.URL, opts.Socks, opts.SocksUser, opts.SocksPass, opts.Timeout)
	if err != nil {
		return BandwidthResult{Error: err.Error()}
	}
	defer body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(body, opts.MaxBytes))
	elapsed := time.Since(start)
	res := BandwidthResult{Bytes: n, DurationMS: float64(elapsed) / float64(time.Millisecond)}
	if err != nil || n == 0 {
		res.Error = "bandwidth transfer failed or empty"
		return res
	}
	res.Mbps = float64(n) * 8 / elapsed.Seconds() / 1e6
	return res
}

func probeDownload(ctx context.Context, address, socks, socksUser, socksPass string, timeout time.Duration) (io.ReadCloser, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("invalid probe URL")
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
	if socks != "" {
		host, port, err := net.SplitHostPort(socks)
		if err != nil || host == "" || port == "" {
			return nil, errors.New("invalid SOCKS5 endpoint")
		}
		// net/http's standard-library SOCKS5 dialer leaves target DNS resolution to the proxy.
		proxy := &url.URL{Scheme: "socks5", Host: socks}
		if socksUser != "" {
			proxy.User = url.UserPassword(socksUser, socksPass)
		}
		tr.Proxy = http.ProxyURL(proxy)
	}
	client := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid probe request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("probe connection failed")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, errors.New("probe returned an unsuccessful HTTP status")
	}
	return resp.Body, nil
}
