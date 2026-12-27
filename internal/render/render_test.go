package render

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stuinx/vey/internal/rules"
	"github.com/stuinx/vey/internal/speedtest"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

const uuid = "97283309-0ab9-4f18-840c-6989ed992039"

func serverFixture() *state.State {
	return &state.State{SchemaVersion: 2, Role: "server", IPv6: true, Server: &state.ServerConfig{
		Domain: "server.example", Port: 443, Path: "/tunnel", Users: []state.User{{ID: "one", UUID: uuid}},
	}}
}

func clientFixture() *state.State {
	return &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.168.1.1/24", ChinaDNS: []string{"223.5.5.5"},
	}}
}

func targetMap(t *testing.T, items []txn.Target) map[string]txn.Target {
	t.Helper()
	targets := make(map[string]txn.Target)
	for _, item := range items {
		name := filepath.Base(item.Path)
		if _, found := targets[name]; found || !filepath.IsAbs(item.Path) || len(item.Content) == 0 {
			t.Fatalf("invalid or duplicate target %s", name)
		}
		targets[name] = item
	}
	return targets
}

func includes(t *testing.T, content []byte, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(string(content), fragment) {
			t.Errorf("rendered target is missing expected syntax %q", fragment)
		}
	}
}

func TestServerRender(t *testing.T) {
	st := serverFixture()
	unboundDefault := filepath.Join(t.TempDir(), "unbound")
	paths, err := RenderServer(st, Options{RunDir: "/run/custom", UnboundDefaultPath: unboundDefault})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, paths)
	if len(targets) != 7 || targets["xray-server.json"].Mode != 0600 || targets["nginx-vey.conf"].Mode != 0644 {
		t.Fatalf("wrong server target count or modes")
	}
	for name, file := range targets {
		if strings.Contains(name, "mosdns") || strings.Contains(string(file.Content), "geoip") || strings.Contains(string(file.Content), "geosite") {
			t.Fatalf("unexpected client rules in server target %s", name)
		}
	}
	includes(t, targets["xray-server.json"].Content, `"listen": "/run/custom/xray-xhttp.sock,0666"`, `"protocol": "vless"`, `"network": "xhttp"`)
	var xray map[string]json.RawMessage
	if err := json.Unmarshal(targets["xray-server.json"].Content, &xray); err != nil || xray["routing"] != nil {
		t.Fatal("default server routing must be absent")
	}
	includes(t, targets["nginx-vey.conf"].Content, "listen 443 ssl;", "listen [::]:443 ssl;", "http2 on;",
		"grpc_pass grpc://unix:/run/custom/xray-xhttp.sock;", "location = /dq", "proxy_pass http://127.0.0.1:1053", "root /var/www/vey")
	includes(t, targets["vey-xray.service"].Content, "RuntimeDirectory=custom\nRuntimeDirectoryMode=0755\n")
	includes(t, targets["unbound-vey.conf"].Content, "interface: 127.0.0.1", "port: 5353", "qname-minimisation: yes", "prefetch: yes")
	if target := targets["unbound"]; target.Path != unboundDefault || target.Mode != 0644 ||
		string(target.Content) != "# Managed by vey: unbound listens on 127.0.0.1:5353 for DoH only.\nRESOLVCONF=false\n" {
		t.Error("incorrect Unbound resolvconf defaults")
	}
	if DefaultOptions().UnboundDefaultPath != "/etc/default/unbound" {
		t.Error("incorrect default path for Debian Unbound defaults")
	}
	includes(t, targets["vey-doh-bridge.service"].Content, "127.0.0.1:5353", "Requires=unbound.service")
}

func TestServerFeatures(t *testing.T) {
	st := serverFixture()
	st.IPv6 = false
	st.DNS = &state.DNSConfig{Mode: "upstream", Upstreams: []string{"[2001:4860:4860::8888]:53"}, DoHPath: "/dns-query"}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	st.Server.Warp = &state.WarpConfig{Enabled: true, PrivateKey: key, PublicKey: key, Address: []string{"192.0.2.2/32"}, Endpoint: "192.0.2.10:2408"}
	st.Server.Forwards = []state.ForwardRule{{ListenPort: 8443, TargetHost: "192.0.2.30", TargetPort: 443, Proto: "tcp,udp"}}
	st.Server.Cert = state.CertConfig{CertFile: "/etc/vey/ssl/fullchain.pem", KeyFile: "/etc/vey/ssl/privkey.pem", TokenFile: "/etc/vey/ssl/cf-token"}
	st.DDNS = &state.DDNSConfig{Enabled: true, Domain: "server.example", IntervalMin: 8}
	st.AutoUpdate = &state.AutoUpdateConfig{Enabled: true, BinaryCron: "20 04 * * 0"}
	files, err := RenderServer(st, Options{UnboundDefaultPath: filepath.Join(t.TempDir(), "unbound")})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	if _, ok := targets["unbound-vey.conf"]; ok || strings.Contains(string(targets["nginx-vey.conf"].Content), "[::]:") {
		t.Fatal("unexpected Unbound output or IPv6 listener")
	}
	if _, ok := targets["unbound"]; ok {
		t.Fatal("unexpected Unbound defaults with upstream DNS")
	}
	includes(t, targets["nginx-vey.conf"].Content, "listen 443 ssl;", "http2 on;")
	includes(t, targets["xray-server.json"].Content, `"protocol": "wireguard"`, `"outboundTag": "warp"`, `"protocol": "dokodemo-door"`)
	includes(t, targets["vey-doh-bridge.service"].Content, "--upstream [2001:4860:4860::8888]:53 --path /dns-query")
	includes(t, targets["vey-ddns.timer"].Content, "OnUnitActiveSec=8min")
	includes(t, targets["vey-self-update.timer"].Content, "OnCalendar=Sun *-*-* 4:20:00")
	includes(t, targets["vey-self-update.service"].Content, "ExecStart=/usr/local/bin/vey update")
	includes(t, targets["vey-cert-renew.service"].Content, "ExecStart=/usr/local/bin/vey cert renew --state /etc/vey/state.json")
	includes(t, targets["vey-cert-renew.timer"].Content, "OnCalendar=daily")
}

func TestRenderServerOpenRC(t *testing.T) {
	st := serverFixture()
	st.DDNS = &state.DDNSConfig{Enabled: true, Domain: "server.example", IntervalMin: 8}
	unboundDefault := filepath.Join(t.TempDir(), "unbound")
	paths, err := RenderServer(st, Options{InitSystem: "openrc", RunDir: "/run/vey", UnboundDefaultPath: unboundDefault})
	if err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]txn.Target, len(paths))
	for _, p := range paths {
		if strings.HasSuffix(p.Path, ".service") || strings.HasSuffix(p.Path, ".timer") {
			t.Fatalf("unexpected systemd unit rendered for openrc: %s", p.Path)
		}
		byPath[p.Path] = p
	}
	if _, ok := byPath["/etc/nginx/http.d/nginx-vey.conf"]; !ok {
		t.Fatal("missing /etc/nginx/http.d/nginx-vey.conf")
	}
	if _, ok := byPath[unboundDefault]; ok {
		t.Fatal("unexpected Debian Unbound defaults on OpenRC")
	}
	xray, ok := byPath["/etc/init.d/vey-xray"]
	if !ok || xray.Mode != 0755 {
		t.Fatalf("missing or wrong mode for /etc/init.d/vey-xray: ok=%v mode=%o", ok, xray.Mode)
	}
	includes(t, xray.Content, "#!/sbin/openrc-run", `command="/usr/local/bin/xray"`, "checkpath -d -m 0755 /run/vey")
	doh, ok := byPath["/etc/init.d/vey-doh-bridge"]
	if !ok || doh.Mode != 0755 {
		t.Fatalf("missing or wrong mode for /etc/init.d/vey-doh-bridge: ok=%v mode=%o", ok, doh.Mode)
	}
	includes(t, doh.Content, "#!/sbin/openrc-run", `command="/usr/local/bin/vey"`, "use unbound", "after unbound")
}

func TestRenderServerNoDoHAndRproxyS(t *testing.T) {
	st := serverFixture()
	st.DNS = &state.DNSConfig{Mode: "none"}
	st.Server.Forwards = []state.ForwardRule{{ListenPort: 33334, TargetHost: "192.0.2.30", TargetPort: 443, Proto: "tcp"}}
	st.Server.RproxyS = &state.RproxyServerConfig{
		Enabled: true, Domain: "hk3.example", ListenPort: 33323, PublicPort: 33323,
		UUID: "12345678-1234-4123-8123-123456789abc", Security: "tls",
		Mappings: []state.RproxyServerMapping{{Name: "home-web", ExtPort: 33335, Proto: "tcp"}},
	}
	unboundDefault := filepath.Join(t.TempDir(), "unbound")
	paths, err := RenderServer(st, Options{InitSystem: "systemd", RunDir: "/run/vey", UnboundDefaultPath: unboundDefault})
	if err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]txn.Target, len(paths))
	for _, p := range paths {
		byPath[p.Path] = p
	}
	if _, ok := byPath["/etc/nginx/conf.d/nginx-vey.conf"]; ok {
		t.Fatal("unexpected nginx config when dns.mode=none")
	}
	if _, ok := byPath["/etc/unbound/unbound.conf.d/unbound-vey.conf"]; ok {
		t.Fatal("unexpected unbound config when dns.mode=none")
	}
	if _, ok := byPath[unboundDefault]; ok {
		t.Fatal("unexpected Unbound defaults when dns.mode=none")
	}
	if _, ok := byPath["/etc/systemd/system/vey-doh-bridge.service"]; ok {
		t.Fatal("unexpected vey-doh-bridge service when dns.mode=none")
	}
	includes(t, byPath["/etc/vey/xray-server.json"].Content,
		`"tag": "xhttp"`, `"port": 443`, `"security": "tls"`, `"alpn"`,
		`"tag": "forward-0"`, `"tag": "rps-tunnel"`, `"tag": "rps-map-home-web"`, `"outboundTag": "portal"`)
}

func TestRenderRelayWithProxyOpenRC(t *testing.T) {
	nft := false
	st := &state.State{
		SchemaVersion: 2, Role: "relay",
		Relay: &state.RelayConfig{
			Engine:   "xray",
			Forwards: []state.ForwardRule{{Name: "f1", ListenPort: 33334, TargetHost: "192.0.2.10", TargetPort: 443, Proto: "tcp"}},
		},
		Proxy: &state.ReverseProxyConfig{
			Enabled: true, ListenPort: 33335,
			Cert: state.CertConfig{CertFile: "/etc/vey/ssl/fullchain.pem", KeyFile: "/etc/vey/ssl/privkey.pem"},
			Routes: []state.ReverseProxyRule{
				{Name: "alist", Domain: "pan.example.com", Upstream: "http://127.0.0.1:33336"},
				{Name: "pve", Domain: "pve.example.com", Upstream: "https://127.0.0.1:33337", Insecure: true},
			},
		},
	}
	paths, err := RenderRelay(st, Options{InitSystem: "openrc", RelayNFTAvailable: &nft})
	if err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]txn.Target, len(paths))
	for _, p := range paths {
		byPath[p.Path] = p
	}
	if _, ok := byPath["/etc/vey/xray-relay.json"]; !ok {
		t.Fatal("missing xray-relay.json")
	}
	if _, ok := byPath["/etc/vey/proxy-routes.json"]; ok {
		t.Fatal("unexpected legacy proxy-routes.json")
	}
	if _, ok := byPath["/etc/init.d/vey-proxy"]; ok {
		t.Fatal("unexpected legacy vey-proxy init script")
	}
	conf, ok := byPath["/etc/nginx/http.d/nginx-vey-proxy.conf"]
	if !ok {
		t.Fatal("missing /etc/nginx/http.d/nginx-vey-proxy.conf")
	}
	includes(t, conf.Content,
		"Host $http_host;", "client_max_body_size 0;", "proxy_buffering off;",
		"proxy_max_temp_file_size 0;", "proxy_set_header Range $http_range;",
		"proxy_pass http://127.0.0.1:33336;", "proxy_ssl_verify off;")
}

func TestRenderClientWithForwardsRproxySAndProxy(t *testing.T) {
	st := clientFixture()
	st.Client.Forwards = []state.ForwardRule{{Name: "f1", ListenPort: 33334, TargetHost: "192.0.2.10", TargetPort: 443, Proto: "tcp"}}
	st.Client.RproxyS = &state.RproxyServerConfig{
		Enabled: true, Domain: "c.example.com", ListenPort: 33335, PublicPort: 33335,
		UUID: "12345678-1234-4123-8123-123456789abc", Security: "tls",
		Mappings: []state.RproxyServerMapping{{Name: "alist-in", ExtPort: 33336, Proto: "tcp"}},
	}
	st.Proxy = &state.ReverseProxyConfig{
		Enabled: true, ListenPort: 33337,
		Cert:   state.CertConfig{CertFile: "/etc/vey/ssl/fullchain.pem", KeyFile: "/etc/vey/ssl/privkey.pem"},
		Routes: []state.ReverseProxyRule{{Name: "alist", Domain: "pan.example.com", Upstream: "http://127.0.0.1:33336"}},
	}
	paths, err := RenderClient(st, nil, Options{WithoutGeoAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]txn.Target, len(paths))
	for _, p := range paths {
		byPath[p.Path] = p
	}
	includes(t, byPath["/etc/vey/xray-client.json"].Content,
		`"tag": "client-forward-0"`, `"tag": "rps-tunnel"`, `"tag": "rps-map-alist-in"`, `"outboundTag": "portal"`)
	if _, ok := byPath["/etc/vey/proxy-routes.json"]; ok {
		t.Fatal("unexpected legacy proxy-routes.json")
	}
	if _, ok := byPath["/etc/nginx/conf.d/nginx-vey-proxy.conf"]; !ok {
		t.Fatal("missing /etc/nginx/conf.d/nginx-vey-proxy.conf")
	}
}

func TestRenderClientOpenRC(t *testing.T) {
	st := clientFixture()
	paths, err := RenderClient(st, nil, Options{InitSystem: "openrc", WithoutGeoAssets: true})
	if err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]txn.Target, len(paths))
	for _, p := range paths {
		if strings.HasSuffix(p.Path, ".service") || strings.HasSuffix(p.Path, ".timer") {
			t.Fatalf("unexpected systemd unit rendered for openrc client: %s", p.Path)
		}
		byPath[p.Path] = p
	}
	for _, name := range []string{"/etc/init.d/vey-nft", "/etc/init.d/vey-xray", "/etc/init.d/vey-mosdns", "/etc/init.d/vey-tproxy"} {
		tgt, ok := byPath[name]
		if !ok || tgt.Mode != 0755 {
			t.Fatalf("missing or wrong mode for %s: ok=%v mode=%o", name, ok, tgt.Mode)
		}
	}
}

func TestClientDefault(t *testing.T) {
	files, err := RenderClient(clientFixture(), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	if strings.Contains(string(targets["vey-xray.service"].Content), "RuntimeDirectoryMode=") {
		t.Fatal("client Xray unit must not configure the server runtime directory mode")
	}
	includes(t, targets["xray-client.json"].Content, `"port": 12345`, `"port": 10808`, `"outboundTag": "block"`, "ext:geoip-lite.dat:private")
	includes(t, targets["mosdns-client.yaml"].Content, `listen: "192.168.1.1:53"`, `socks5: "127.0.0.1:10808"`,
		"qname $direct_list", "!qname $direct_list", "exec: reject 2", "matches: qtype 28")
	nft := targets["nft-vey.conf"]
	includes(t, nft.Content, "table inet vey {", "chain dns_redirect", "chain dns_policy", "chain forward_guard",
		"th dport 853 counter drop", "ip daddr @doh4",
		"meta l4proto { tcp, udp } tproxy ip to :12345 meta mark set 0x1 accept", "output_guard")
	if strings.Contains(string(nft.Content), "set cn6") || strings.Contains(string(nft.Content), "flowtable") {
		t.Fatal("unexpected IPv6 or flowtable rule")
	}
	for _, name := range []string{"xray-client.json", "mosdns-client.yaml", "nft-vey.conf"} {
		if targets[name].Mode != 0600 {
			t.Errorf("%s did not use 0600", name)
		}
	}
	if targets["tproxy-route.sh"].Mode != 0755 {
		t.Error("route script is not executable")
	}
}

func TestClientDNSListen(t *testing.T) {
	for _, tc := range []struct {
		name, cidr, lanIP, listen, want string
	}{
		{"network fallback", "10.0.0.0/24", "", "", "0.0.0.0"},
		{"host prefix", "10.0.0.5/32", "", "", "10.0.0.5"},
		{"interface address", "10.0.0.0/24", "10.0.0.5", "", "10.0.0.5"},
		{"explicit override", "10.0.0.0/24", "10.0.0.5", "10.0.0.6:53", "10.0.0.6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := clientFixture()
			st.Client.LanCIDR = tc.cidr
			st.DNS = &state.DNSConfig{Listen: tc.listen}
			files, err := RenderClient(st, nil, Options{LanIP: tc.lanIP})
			if err != nil {
				t.Fatal(err)
			}
			targets := targetMap(t, files)
			if count := strings.Count(string(targets["mosdns-client.yaml"].Content), `listen: "`+tc.want+`:53"`); count != 2 {
				t.Errorf("found %d matching DNS listeners, want TCP and UDP", count)
			}
			if tc.want == "0.0.0.0" {
				includes(t, targets["nft-vey.conf"].Content, "th dport 53 redirect to :53")
			} else {
				includes(t, targets["nft-vey.conf"].Content, "th dport 53 dnat ip to "+tc.want+":53")
			}
		})
	}
}

func TestClientFeatures(t *testing.T) {
	st := clientFixture()
	st.IPv6 = true
	st.AutoUpdate = &state.AutoUpdateConfig{Enabled: true, BinaryCron: "@daily"}
	c := st.Client
	c.PrimaryTag = "main"
	c.Nodes = []state.NodeConfig{
		{Tag: "main", Domain: "main.example", Port: 443, UUID: uuid, Protocol: "vless", Transport: "tcp", TLS: true},
		{Tag: "other", Domain: "other.example", Port: 443, UUID: uuid, Protocol: "vmess", Transport: "ws", Path: "/ws", TLS: true, HasDoH: true},
	}
	c.Routing = &state.RoutingConfig{Groups: []state.PolicyGroup{{Tag: "stream", Nodes: []string{"main", "other"}}},
		Rules: []state.RoutingRule{{Domain: []string{"geosite:streaming"}, Group: "stream"}}}
	c.Fwd0 = &state.FwdConfig{Enabled: true, Users: []state.User{{ID: "one", UUID: uuid}}}
	c.Fwd1 = &state.FwdConfig{Enabled: true, Transport: "tcp", Users: []state.User{{ID: "one", UUID: uuid}}}
	c.RproxyC = &state.RproxyConfig{Enabled: true, ServerHost: "relay.example", ServerPort: 443, UUID: uuid, Security: "tls",
		Mappings: []state.RproxyMapping{{Name: "home", Tag: "home", ExtPort: 18443, TargetHost: "127.0.0.1", TargetPort: 18443}}}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	c.WireGuard = &state.WireGuardConfig{Enabled: true, PrivateKey: key, ListenPort: 51820, SubnetCIDR: "10.10.0.1/24",
		Peers: []state.WGPeer{{Name: "peer", Address: "10.10.0.2/32", PublicKey: key}}}
	c.Perf = &state.PerfConfig{CNDirect: true, Flowtable: true, CAKE: true, CAKEBandwidth: "100mbit"}
	c.Adblock = &state.AdblockConfig{Enabled: true, Allow: []string{"allow.example"}, Block: []string{"block.example"}}
	cache := []byte("# sha256=" + strings.Repeat("a", 64) + " ipv6=true\n" +
		"set cn4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }\n" +
		"set cn6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 }; }\n")
	files, err := RenderClient(st, cache, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	includes(t, targets["vey-rules-update.service"].Content, "ExecStart=/usr/local/bin/vey rules update --state /etc/vey/state.json --rules-dir /etc/vey/rules")
	includes(t, targets["vey-self-update.service"].Content, "ExecStart=/usr/local/bin/vey update")
	includes(t, targets["xray-client.json"].Content, "observatory", "leastPing", "ext:geosite-lite.dat:streaming",
		`"port": 18443`, `"port": 18444`, `"protocol": "vmess"`, `"fingerprint": "ios"`, `"redirect": "127.0.0.1:18443"`)
	mosdns := targets["mosdns-client.yaml"].Content
	includes(t, mosdns, "https://other.example:443/dq", "'!qname $adblock_allow'", "adblock-list.txt", `listen: "[::]:53"`)
	if strings.Contains(string(mosdns), "socks5:") {
		t.Fatal("standard DoH should go directly to the server")
	}
	includes(t, targets["nft-vey.conf"].Content, "192.0.2.0/24", "2001:db8::/32", "ip daddr @cn4 return", "ip6 daddr @cn6 return", "flowtable vey_ft",
		"meta l4proto { tcp, udp } tproxy ip6 to [::1]:12345 meta mark set 0x1 accept")
	includes(t, targets["tproxy-route.sh"].Content, "cake bandwidth 100mbit", "-6 route replace local ::/0")
	includes(t, targets["wg0.conf"].Content, "AllowedIPs = 10.10.0.2/32")
	if targets["wg0.conf"].Mode != 0600 {
		t.Fatal("WireGuard private key file must be 0600")
	}
}

func TestRenderRejectsInjectionAndConflicts(t *testing.T) {
	st := serverFixture()
	st.Server.Path = "/tunnel;include"
	if _, err := RenderServer(st, Options{UnboundDefaultPath: filepath.Join(t.TempDir(), "unbound")}); err == nil {
		t.Fatal("accepted unsafe nginx path")
	}
	client := clientFixture()
	bad := []byte("# sha256=" + strings.Repeat("a", 64) + " ipv6=false\nset cn4 { type ipv4_addr; flags interval; elements = { 1.1.1.1;delete table inet vey }; }\n")
	if _, err := RenderClient(client, bad, Options{}); err == nil {
		t.Fatal("accepted injected nft syntax")
	}
	client.Client.Fwd0 = &state.FwdConfig{Enabled: true}
	client.Client.Fwd1 = &state.FwdConfig{Enabled: true, ListenPort: 18443}
	if _, err := RenderClient(client, nil, Options{}); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatal("default and explicit FWD ports should conflict")
	}
}

func TestRproxyVLESSReverse(t *testing.T) {
	for _, tc := range []struct {
		name, host, security, sni, wantSecurity, wantSNI string
	}{
		{"tls", "relay.example", "tls", "reverse.example", "tls", "reverse.example"},
		{"default", "relay.example", "", "", "tls", "relay.example"},
		{"none", "192.168.1.3", "none", "reverse.example", "none", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := clientFixture()
			st.Client.RproxyC = &state.RproxyConfig{
				Enabled: true, ServerHost: tc.host, ServerPort: 443, UUID: uuid, Security: tc.security, SNI: tc.sni,
				Mappings: []state.RproxyMapping{{Name: "home", Tag: "custom", ExtPort: 18443, Proto: "tcp,udp",
					TargetHost: "192.168.1.2", TargetPort: 8443}},
			}
			files, err := RenderClient(st, nil, Options{})
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Reverse   json.RawMessage
				Outbounds []map[string]any
				Routing   struct{ Rules []map[string]any }
			}
			if err := json.Unmarshal(targetMap(t, files)["xray-client.json"].Content, &config); err != nil {
				t.Fatal("cannot decode rendered Xray configuration")
			}
			if config.Reverse != nil {
				t.Fatal("legacy top-level reverse configuration is present")
			}
			outbounds := make(map[string]map[string]any)
			for _, outbound := range config.Outbounds {
				tag, _ := outbound["tag"].(string)
				outbounds[tag] = outbound
			}
			stream := map[string]any{"network": "tcp", "security": tc.wantSecurity, "sockopt": map[string]any{
				"mark": float64(2), "tcpNoDelay": true, "tcpKeepAliveInterval": float64(15), "tcpKeepAliveIdle": float64(60),
			}}
			if tc.wantSNI != "" {
				stream["tlsSettings"] = map[string]any{"serverName": tc.wantSNI, "fingerprint": "ios"}
			}
			wantBridge := map[string]any{
				"tag": "rproxy-bridge", "protocol": "vless", "streamSettings": stream,
				"settings": map[string]any{"address": tc.host, "port": float64(443), "id": uuid,
					"encryption": "none", "reverse": map[string]any{"tag": "bridge"}},
			}
			if !reflect.DeepEqual(outbounds["rproxy-bridge"], wantBridge) {
				t.Fatal("VLESS reverse outbound differs from expected configuration")
			}
			wantMapping := map[string]any{
				"tag": "rproxy-map-home", "protocol": "freedom",
				"streamSettings": map[string]any{"sockopt": map[string]any{"mark": float64(2)}},
				"settings":       map[string]any{"redirect": "192.168.1.2:8443", "finalRules": []any{map[string]any{"action": "allow"}}},
			}
			if !reflect.DeepEqual(outbounds["rproxy-map-home"], wantMapping) {
				t.Fatal("freedom mapping outbound differs from expected configuration")
			}
			wantRules := []map[string]any{
				{"type": "field", "inboundTag": []any{"bridge"}, "ip": []any{"127.0.0.1"}, "port": "18443",
					"network": "tcp,udp", "outboundTag": "rproxy-map-home"},
				{"type": "field", "inboundTag": []any{"bridge"}, "outboundTag": "block"},
			}
			if len(config.Routing.Rules) < len(wantRules) || !reflect.DeepEqual(config.Routing.Rules[:len(wantRules)], wantRules) {
				t.Fatal("reverse mapping and block fallback must precede the general routing rules")
			}
		})
	}
}

func TestLayeredRoutingOrderAndCNDirectExceptions(t *testing.T) {
	st := clientFixture()
	st.IPv6 = true
	c := st.Client
	c.PrimaryTag = "main"
	c.Nodes = []state.NodeConfig{{Tag: "main", Domain: "relay.example", Port: 443, UUID: uuid, Transport: "tcp"}}
	c.RproxyC = &state.RproxyConfig{Enabled: true, ServerHost: "relay.example", ServerPort: 443, UUID: uuid}
	c.Fwd0 = &state.FwdConfig{Enabled: true, Users: []state.User{{ID: "main", UUID: uuid}}}
	c.Perf = &state.PerfConfig{CNDirect: true}
	c.Routing = &state.RoutingConfig{
		Rules: []state.RoutingRule{
			{Source: []string{"192.168.1.12", "2001:db8:1::8/64"}, Domain: []string{"full:test.example"}, IP: []string{"203.0.113.0/24"}, Outbound: "block"},
			{Source: []string{"192.168.1.13"}, Outbound: "direct"},
		},
		Presets: []state.PresetRule{{Name: "netflix", Outbound: "proxy"}},
		Lan: []state.LanRule{
			{Name: "media", Source: []string{"192.168.1.14", "192.168.1.128/25", "2001:db8:2::8"}, Outbound: "main"},
			{Name: "work", Source: []string{"192.168.1.15"}, Outbound: "direct"},
		},
	}
	cache := []byte("# sha256=" + strings.Repeat("a", 64) + " ipv6=true\n" +
		"set cn4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 }; }\n" +
		"set cn6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 }; }\n")
	files, err := RenderClient(st, cache, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	var cfg struct {
		Routing struct{ Rules []map[string]any }
	}
	if err := json.Unmarshal(targets["xray-client.json"].Content, &cfg); err != nil {
		t.Fatal(err)
	}
	got := cfg.Routing.Rules
	want := []map[string]any{
		{"inboundTag": []any{"bridge"}, "outboundTag": "block"},
		{"inboundTag": []any{"socks-probe"}, "user": []any{"main"}, "outboundTag": "vey-node-0-main"},
		{"inboundTag": []any{"socks-dns"}},
		{"inboundTag": []any{"socks-probe"}, "outboundTag": "block"},
		{"inboundTag": []any{"fwd0"}},
		{"source": []any{"192.168.1.12", "2001:db8:1::8/64"}, "domain": []any{"full:test.example"}, "ip": []any{"203.0.113.0/24"}, "outboundTag": "block"},
		{"source": []any{"192.168.1.13"}, "network": "tcp,udp", "outboundTag": "direct"},
		{"domain": []any{"ext:geosite-lite.dat:netflix"}, "outboundTag": "vey-node-0-main"},
		{"ip": []any{"ext:geoip-lite.dat:netflix"}, "outboundTag": "vey-node-0-main"},
		{"source": []any{"192.168.1.14", "192.168.1.128/25", "2001:db8:2::8"}, "ip": []any{"ext:geoip-lite.dat:private"}, "outboundTag": "direct"},
		{"source": []any{"192.168.1.14", "192.168.1.128/25", "2001:db8:2::8"}, "network": "tcp,udp", "outboundTag": "vey-node-0-main"},
		{"source": []any{"192.168.1.15"}, "network": "tcp,udp", "outboundTag": "direct"},
		{"ip": []any{"ext:geoip-lite.dat:private"}, "outboundTag": "direct"},
		{"domain": []any{"ext:geosite-lite.dat:cn"}, "outboundTag": "direct"},
		{"ip": []any{"ext:geoip-lite.dat:cn"}, "outboundTag": "direct"},
		{"network": "tcp,udp", "outboundTag": "vey-node-0-main"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d routes, want %d", len(got), len(want))
	}
	for i, route := range want {
		for key, value := range route {
			if !reflect.DeepEqual(got[i][key], value) {
				t.Errorf("rule %d field %s = %v, want %v", i, key, got[i][key], value)
			}
		}
	}
	nft := string(targets["nft-vey.conf"].Content)
	for _, family := range []struct {
		name, cn, proxy string
		sources         []string
	}{
		{"ip", "cn4", ":12345", []string{"192.168.1.12", "192.168.1.14", "192.168.1.128/25"}},
		{"ip6", "cn6", "[::1]:12345", []string{"2001:db8:1::/64", "2001:db8:2::8"}},
	} {
		bypass := strings.Index(nft, family.name+" daddr @"+family.cn+" return")
		for _, source := range family.sources {
			line := family.name + " saddr " + source + " " + family.name + " daddr @" + family.cn +
				" meta l4proto { tcp, udp } tproxy " + family.name + " to " + family.proxy + " meta mark set 0x1 accept"
			if i := strings.Index(nft, line); i < 0 || i >= bypass {
				t.Errorf("missing source exception before CN bypass: %s", source)
			}
		}
	}
	if strings.Contains(nft, "ip saddr 192.168.1.13 ") || strings.Contains(nft, "ip saddr 192.168.1.15 ") {
		t.Fatal("direct sources should not bypass CN direct")
	}
}

func TestLocalHostsRunsBeforeDNSPolicies(t *testing.T) {
	st := clientFixture()
	st.Client.Hosts = []state.HostEntry{{Domain: "Printer.Example.", IP: "192.168.1.5"}, {Domain: "v6.example", IP: "2001:db8::5"}}
	st.Client.Adblock = &state.AdblockConfig{Enabled: true, Allow: []string{"allow.example"}, Block: []string{"block.example"}}
	files, err := RenderClient(st, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	body := string(targetMap(t, files)["mosdns-client.yaml"].Content)
	includes(t, []byte(body), "type: hosts\n    args:\n      entries:", `"printer.example 192.168.1.5"`, `"v6.example 2001:db8::5"`,
		"exec: $local_hosts\n      - matches: has_resp\n        exec: accept")
	local := strings.Index(body, "exec: $local_hosts")
	for _, exec := range []string{"exec: jump adblock_check", "exec: $dns_cache", "exec: $remote_upstream"} {
		if idx := strings.Index(body, exec); local < 0 || idx <= local {
			t.Fatalf("hosts must run before %s", exec)
		}
	}
}

func TestLandingDirectTLSAndWarp(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	st := &state.State{SchemaVersion: 2, Role: "landing", IPv6: true, Landing: &state.LandingConfig{
		Domain: "landing.example", Path: "/x", TCPPort: 8443, Users: []state.User{{ID: "one", UUID: uuid}},
		Warp: &state.WarpConfig{Enabled: true, PrivateKey: key, PublicKey: key, Address: []string{"172.16.0.2/32"}, Endpoint: "warp.example:2408"},
		Cert: state.CertConfig{TokenFile: "/etc/vey/ssl/token", CertFile: "/etc/vey/ssl/fullchain.pem", KeyFile: "/etc/vey/ssl/privkey.pem"},
	}, AutoUpdate: &state.AutoUpdateConfig{Enabled: true}}
	files, err := RenderLanding(st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	targets := targetMap(t, files)
	xray := targets["xray-landing.json"]
	if xray.Mode != 0600 || targets["99-vey-bbr.conf"].Mode != 0644 || targets["vey-xray.service"].Mode != 0644 ||
		targets["vey-cert-renew.timer"].Path == "" || targets["vey-self-update.timer"].Path == "" {
		t.Fatal("landing deployment modes or scheduled units incorrect")
	}
	includes(t, xray.Content, `"network": "raw"`, `"network": "xhttp"`, `"port": 443`, `"port": 8443`, `"security": "tls"`,
		`"listen": "::"`, `"protocol": "wireguard"`, `"outboundTag": "warp"`)
	for name := range targets {
		if strings.Contains(name, "nginx") || strings.Contains(name, "mosdns") || strings.Contains(name, "doh") {
			t.Fatalf("unexpected landing target %s", name)
		}
	}
}

func TestRelayEnginesAndVLESSReverse(t *testing.T) {
	available := true
	st := &state.State{SchemaVersion: 2, Role: "relay", IPv6: true, Relay: &state.RelayConfig{
		Forwards: []state.ForwardRule{{Name: "ipv4", ListenPort: 10443, TargetHost: "192.0.2.1", TargetPort: 443, Proto: "tcp,udp"},
			{Name: "ipv6", ListenPort: 10444, TargetHost: "2001:db8::1", TargetPort: 444}},
		RproxyS: &state.RproxyServerConfig{Enabled: true, ListenPort: 443, UUID: uuid, Security: "tls",
			Mappings: []state.RproxyServerMapping{{Name: "home", ExtPort: 8843, Proto: "tcp,udp"}}},
	}}
	for _, tc := range []struct {
		name string
		opts Options
		nft  bool
	}{
		{"auto fallback", Options{}, false}, {"auto nft", Options{RelayNFTAvailable: &available}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files, err := RenderRelay(st, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			targets := targetMap(t, files)
			if (targets["vey-relay-nft.service"].Path != "") != tc.nft {
				t.Fatal("wrong relay service")
			}
			if tc.nft {
				includes(t, targets["nft-vey-relay.conf"].Content, "table inet vey_relay", "tcp dport 10443 dnat ip to 192.0.2.1:443",
					"udp dport 10443 dnat ip to 192.0.2.1:443", "tcp dport 10444 dnat ip6 to [2001:db8::1]:444", "masquerade")
			}
			var got struct {
				Reverse  json.RawMessage
				Inbounds []struct {
					Tag, Listen string
					Settings    struct {
						Clients          []struct{ Reverse struct{ Tag string } }
						Address, Network string
						Port             int
					}
					StreamSettings struct {
						Security    string
						TLSSettings json.RawMessage
					}
				}
			}
			raw := targets["xray-relay.json"].Content
			if err := json.Unmarshal(raw, &got); err != nil || got.Reverse != nil {
				t.Fatal("legacy reverse present or invalid JSON")
			}
			var tunnel, mapping, forward bool
			for _, in := range got.Inbounds {
				switch in.Tag {
				case "rps-tunnel":
					tunnel = in.Listen == "::" && len(in.Settings.Clients) == 1 && in.Settings.Clients[0].Reverse.Tag == "portal" &&
						in.StreamSettings.Security == "tls" && in.StreamSettings.TLSSettings != nil
				case "rps-map-home":
					mapping = in.Settings.Address == "127.0.0.1" && in.Settings.Port == 8843 && in.Settings.Network == "tcp,udp"
				case "relay-forward-0":
					forward = true
				}
			}
			if !tunnel || !mapping || forward == tc.nft {
				t.Fatal("incorrect VLESS reverse or forward inbounds")
			}
			includes(t, raw, `"outboundTag": "portal"`, `"tcpKeepAliveIdle": 60`)
		})
	}
	st.Relay.RproxyS.Security = "none"
	files, err := RenderRelay(st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw := targetMap(t, files)["xray-relay.json"].Content
	if strings.Contains(string(raw), `"tlsSettings"`) {
		t.Fatal("cleartext tunnel has TLS settings")
	}
	st.Relay.Forwards[0].TargetHost = "target.example"
	if RelayEngine(st, Options{RelayNFTAvailable: &available}) != "xray" {
		t.Fatal("auto must fall back for hostnames")
	}
}

func TestExpandedPresetsRenderAttributeAndLiteralMatchers(t *testing.T) {
	st := clientFixture()
	st.Client.Routing = &state.RoutingConfig{}
	for _, p := range rules.Presets() {
		st.Client.Routing.Presets = append(st.Client.Routing.Presets, state.PresetRule{Name: p.Name, Outbound: "block"})
	}
	files, err := RenderClient(st, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	data := targetMap(t, files)["xray-client.json"].Content
	var config struct {
		Routing struct {
			Rules []struct {
				Domain, IP  []string
				OutboundTag string
			}
		}
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	var domains, ips []string
	for _, r := range config.Routing.Rules {
		if r.OutboundTag == "block" {
			domains, ips = append(domains, r.Domain...), append(ips, r.IP...)
		}
	}
	for _, match := range []string{
		"ext:geosite-lite.dat:tvb", "ext:geosite-lite.dat:bahamut", "ext:geosite-lite.dat:hbo", "ext:geosite-lite.dat:hulu",
		"ext:geosite-lite.dat:apple@cn", "ext:geosite-lite.dat:steam@cn", "ext:geosite-lite.dat:category-games@cn", "domain:steamserver.net",
	} {
		if !strings.Contains(strings.Join(domains, "\n")+"\n", match+"\n") {
			t.Errorf("missing rendered domain matcher %q", match)
		}
	}
	includes(t, data, `"ext:geoip-lite.dat:netflix"`)
	if strings.Contains(string(data), "ext:geosite-lite.dat:domain:steamserver.net") || len(ips) != 4 {
		t.Fatal("literal domain or preset IP matchers rendered incorrectly")
	}
}

func TestNodeSOCKSProbeRoutes(t *testing.T) {
	st := clientFixture()
	for _, ipv6 := range []bool{false, true} {
		st.IPv6 = ipv6
		st.Client.PrimaryTag = "east"
		st.Client.Nodes = []state.NodeConfig{
			{Tag: "east", Domain: "east.example", Port: 443, UUID: uuid, Transport: "tcp"},
			{Tag: "west", Domain: "west.example", Port: 443, UUID: uuid, Transport: "tcp"},
		}
		files, err := RenderClient(st, nil, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Inbounds []struct {
				Tag, Listen, Protocol string
				Port                  int
				Settings              struct {
					Auth     string
					UDP      bool
					Accounts []struct{ User, Pass string }
				}
			}
			Routing struct {
				Rules []struct {
					InboundTag, User []string
					OutboundTag      string
				}
			}
		}
		if err := json.Unmarshal(targetMap(t, files)["xray-client.json"].Content, &config); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, in := range config.Inbounds {
			if in.Tag != "socks-probe" {
				continue
			}
			found = true
			if in.Listen != "127.0.0.1" || in.Port != 10809 || in.Protocol != "socks" ||
				in.Settings.Auth != "password" || in.Settings.UDP || len(in.Settings.Accounts) != 2 {
				t.Fatal("unexpected probe inbound")
			}
			for i, tag := range []string{"east", "west"} {
				account := in.Settings.Accounts[i]
				if account.User != tag || account.Pass != speedtest.ProbeSocksPass {
					t.Fatal("unexpected probe account")
				}
			}
		}
		routes := config.Routing.Rules
		if !found || len(routes) < 4 || !reflect.DeepEqual(routes[2].InboundTag, []string{"socks-dns"}) {
			t.Fatal("probe routes must precede the DNS route")
		}
		for i, tag := range []string{"east", "west"} {
			rule := routes[i]
			if !reflect.DeepEqual(rule.InboundTag, []string{"socks-probe"}) || !reflect.DeepEqual(rule.User, []string{tag}) ||
				rule.OutboundTag != "vey-node-"+strconv.Itoa(i)+"-"+tag {
				t.Fatal("probe route does not target the selected node")
			}
		}
		if !reflect.DeepEqual(routes[3].InboundTag, []string{"socks-probe"}) || routes[3].OutboundTag != "block" {
			t.Fatal("unmatched probe traffic must not fall through to general routing")
		}
		st.Client.Fwd0 = &state.FwdConfig{Enabled: true, ListenPort: 10809}
		if _, err := RenderClient(st, nil, Options{}); err == nil || !strings.Contains(err.Error(), "SOCKS probe") {
			t.Fatal("accepted conflicting probe port")
		}
		st.Client.Fwd0 = nil
	}
	files, err := RenderClient(clientFixture(), nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(targetMap(t, files)["xray-client.json"].Content), "socks-probe") {
		t.Fatal("rendered probe without nodes")
	}
}
