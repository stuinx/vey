package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/render"
	"github.com/stuinx/vey/internal/rules"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
	"github.com/stuinx/vey/internal/updater"
)

const (
	nodeUUID = "01234567-89ab-4cde-8123-456789abcdef"
	token    = "test-token-in-config"
	hash     = "test-password-hash"
)

type fakeRunner struct {
	mu            sync.Mutex
	restarts      []string
	stops         []string
	disables      []string
	reloads       []string
	daemonReloads int
	failOnce      bool
	onXrayRestart func() error
}

func (r *fakeRunner) DaemonReload(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.daemonReloads++
	return nil
}
func (r *fakeRunner) Enable(context.Context, string) error { return nil }
func (r *fakeRunner) Disable(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.disables = append(r.disables, name)
	return nil
}
func (r *fakeRunner) Reload(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reloads = append(r.reloads, name)
	return nil
}
func (r *fakeRunner) Stop(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stops = append(r.stops, name)
	return nil
}
func (r *fakeRunner) IsActive(context.Context, string) (bool, error) { return true, nil }
func (r *fakeRunner) Restart(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restarts = append(r.restarts, name)
	if r.failOnce && name == "vey-xray.service" {
		r.failOnce = false
		return errors.New(nodeUUID)
	}
	if name == "vey-xray.service" && r.onXrayRestart != nil {
		return r.onXrayRestart()
	}
	return nil
}

func newApp(t *testing.T) (*App, *fakeRunner) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRunner{}
	a := &App{Version: "m3-test", Runner: r, Opts: render.Options{SkipBootstrap: true,
		EtcDir: dir + "/etc", RunDir: "/run/vey", RulesDir: dir + "/rules",
		SystemdDir: dir + "/systemd", SysctlDir: dir + "/sysctl",
		NginxConfPath: dir + "/nginx.conf", NginxSiteDir: dir + "/www", UnboundConfPath: dir + "/unbound.conf",
		UnboundDefaultPath: dir + "/unbound",
	}, Txn: txn.Manager{StatePath: dir + "/state.json", StatePrevPath: dir + "/state.prev.json",
		TxnDir: dir + "/txn", LockPath: dir + "/txn/lock"}}
	return a, r
}

func installServer(t *testing.T, a *App) {
	t.Helper()
	if err := a.InstallServer(context.Background(), InstallServerRequest{
		Config: state.ServerConfig{Domain: "server.example", Port: 8443, Path: "/endpoint"},
	}); err != nil {
		t.Fatal(err)
	}
}

func installClient(t *testing.T, a *App) {
	t.Helper()
	if err := a.InstallClient(context.Background(), InstallClientRequest{
		Config: state.ClientConfig{LanInterface: "eth0", LanCIDR: "192.168.4.1/24"},
	}); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInstallAndUserManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	var checked bool
	a.ValidateConfig = func(_ context.Context, st *state.State, stage string, files []txn.Target) error {
		checked = true
		if _, err := state.Load(filepath.Join(stage, "state.json")); err != nil {
			return err
		}
		for _, target := range files {
			if _, err := os.Stat(filepath.Join(stage, "targets", strings.TrimPrefix(target.Path, "/"))); err != nil {
				return err
			}
		}
		return nil
	}
	installServer(t, a)
	if !checked {
		t.Fatal("configuration validator bypassed")
	}
	if err := a.UserAdd(ctx, "first user", ""); err != nil {
		t.Fatal(err)
	}
	users, err := a.UserList(ctx)
	if err != nil || len(users) != 1 || users[0] != "first user" {
		t.Fatalf("unexpected user list: %v, %v", users, err)
	}
	link, err := a.UserShow(ctx, "first user")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "vless" || u.Port() != "8443" || u.Query().Get("sni") != "server.example" ||
		u.Query().Get("path") != "/endpoint" || u.Query().Get("type") != "xhttp" || len(u.User.Username()) != 36 ||
		u.User.Username()[14] != '4' || !strings.Contains("89ab", u.User.Username()[19:20]) {
		t.Fatal("user link does not contain a standard v4 UUID and configured TLS/XHTTP parameters")
	}
	if err := a.UserDel(ctx, "first user"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UserShow(ctx, "first user"); err == nil {
		t.Fatal("deleted user still exists")
	}
	if _, err := state.Load(a.Txn.StatePrevPath); err != nil {
		t.Fatal("transaction did not retain the previous state")
	}
}

func TestInstallPersistsExternalCertificatePair(t *testing.T) {
	for _, role := range []string{"server", "landing"} {
		t.Run(role, func(t *testing.T) {
			a, _ := newApp(t)
			ctx := context.Background()
			chain, key, _ := forwardingCert(t, t.TempDir(), 30)
			cfg := state.CertConfig{CertFile: chain, KeyFile: key}
			var configPath string
			var err error
			switch role {
			case "server":
				err = a.InstallServer(ctx, InstallServerRequest{Config: state.ServerConfig{
					Domain: "home.example", Port: 443, Path: "/xhttp", Cert: cfg,
				}})
				configPath = a.Opts.NginxConfPath
			case "landing":
				err = a.InstallLanding(ctx, InstallLandingRequest{Config: state.LandingConfig{
					Domain: "home.example", ListenPort: 443, Cert: cfg,
				}})
				configPath = filepath.Join(a.Opts.EtcDir, "xray-landing.json")
			}
			if err != nil {
				t.Fatal(err)
			}
			dstChain := filepath.Join(a.Opts.EtcDir, "ssl", "fullchain.pem")
			dstKey := filepath.Join(a.Opts.EtcDir, "ssl", "privkey.pem")
			for _, pair := range []struct {
				src, dst string
				mode     os.FileMode
			}{{chain, dstChain, 0644}, {key, dstKey, 0600}} {
				info, err := os.Stat(pair.dst)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != pair.mode || !bytes.Equal(read(t, pair.src), read(t, pair.dst)) {
					t.Errorf("%s has incorrect contents or permissions", filepath.Base(pair.dst))
				}
				if err := os.Remove(pair.src); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.UserAdd(ctx, "guest", ""); err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(ctx); err != nil {
				t.Fatal(err)
			}
			st, err := state.Load(a.Txn.StatePath)
			if err != nil {
				t.Fatal(err)
			}
			if cfg := st.ActiveCertificate(); cfg == nil || cfg.CertFile != dstChain || cfg.KeyFile != dstKey {
				t.Fatal("state does not record the managed certificate paths")
			}
			config := read(t, configPath)
			if !bytes.Contains(config, []byte(dstChain)) || !bytes.Contains(config, []byte(dstKey)) {
				t.Fatal("rendered config does not use the managed certificate paths")
			}
		})
	}
}

func TestInstallServerRejectsMismatchedCertificatePair(t *testing.T) {
	a, _ := newApp(t)
	chain, _, _ := forwardingCert(t, t.TempDir(), 31)
	_, key, _ := forwardingCert(t, t.TempDir(), 32)
	err := a.InstallServer(context.Background(), InstallServerRequest{Config: state.ServerConfig{
		Domain: "home.example", Port: 443, Path: "/xhttp",
		Cert: state.CertConfig{CertFile: chain, KeyFile: key},
	}})
	if err == nil || !strings.Contains(err.Error(), "mismatched private key") {
		t.Fatalf("expected a certificate mismatch error, got %v", err)
	}
	for _, path := range []string{a.Txn.StatePath, filepath.Join(a.Opts.EtcDir, "ssl"), a.Opts.UnboundDefaultPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("failed install modified %s", filepath.Base(path))
		}
	}
}

func TestUninstallManagedDeployment(t *testing.T) {
	for _, row := range []struct {
		name, defaults  string
		keepSSL, openRC bool
	}{
		{"keep SSL", "# Managed by vey\nRESOLVCONF=false\n", true, false},
		{"remove SSL and preserve vendor defaults", "RESOLVCONF=true\n# Managed by vey\n", false, false},
		{"OpenRC", "", false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			a, runner := newApp(t)
			dir := filepath.Dir(a.Opts.EtcDir)
			a.Opts.RunDir = filepath.Join(dir, "run")
			a.Opts.NFTPath = filepath.Join(dir, "missing-nft")
			a.Opts.OpenRCDir = filepath.Join(dir, "openrc")
			unitDir, units := a.Opts.SystemdDir, []string{"vey-xray.service", "vey-self-update.timer"}
			if row.openRC {
				a.Opts.InitSystem = "openrc"
				unitDir, units = a.Opts.OpenRCDir, []string{"vey-xray"}
			}
			ssl := filepath.Join(a.Opts.EtcDir, "ssl", "privkey.pem")
			paths := []string{
				filepath.Join(a.Opts.EtcDir, "state.json"),
				filepath.Join(a.Opts.RunDir, "socket"),
				a.Opts.NginxConfPath,
				filepath.Join(filepath.Dir(a.Opts.NginxConfPath), "nginx-vey-proxy.conf"),
				a.Opts.UnboundConfPath,
				filepath.Join(filepath.Dir(a.Opts.UnboundConfPath), "vey.conf"),
				filepath.Join(a.Opts.SysctlDir, "99-vey-bbr.conf"),
				filepath.Join(a.Opts.SysctlDir, "99-zz-vey-boot.conf"),
			}
			for _, unit := range units {
				paths = append(paths, filepath.Join(unitDir, unit))
			}
			unrelated := []string{filepath.Join(unitDir, "other.service"), filepath.Join(a.Opts.SysctlDir, "99-other.conf"),
				filepath.Join(dir, "apt", "sources.list"), filepath.Join(dir, "bin", "xray")}
			for _, path := range append(append(slices.Clone(paths), unrelated...), ssl) {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if row.defaults != "" {
				if err := os.WriteFile(a.Opts.UnboundDefaultPath, []byte(row.defaults), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.Uninstall(context.Background(), row.keepSSL); err != nil {
				t.Fatal(err)
			}
			if row.keepSSL {
				unrelated = append(unrelated, ssl)
			} else {
				paths = append(paths, a.Opts.EtcDir)
			}
			if row.defaults == "" || strings.HasPrefix(row.defaults, "# Managed by vey") {
				paths = append(paths, a.Opts.UnboundDefaultPath)
			} else if got := string(read(t, a.Opts.UnboundDefaultPath)); got != row.defaults {
				t.Fatal("unmanaged Unbound defaults were changed")
			}
			for _, path := range paths {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("managed path was not removed: %s", path)
				}
			}
			for _, path := range unrelated {
				if string(read(t, path)) != "fixture" {
					t.Errorf("preserved path was changed: %s", path)
				}
			}
			wantUnits, wantDaemon := []string{"vey-self-update.timer", "vey-xray.service"}, 1
			if row.openRC {
				wantUnits, wantDaemon = []string{"vey-xray.service"}, 0
			}
			if !slices.Equal(runner.stops, wantUnits) || !slices.Equal(runner.disables, wantUnits) ||
				!slices.Equal(runner.reloads, []string{"nginx.service"}) || runner.daemonReloads != wantDaemon {
				t.Fatal("incorrect unit cleanup or reload")
			}
		})
	}
}

func writeAssets(t *testing.T, dir string, alternate bool) {
	t.Helper()
	ip := byte(192)
	if alternate {
		ip = 198
	}
	ipList := rules.GeoIPList{Entries: []rules.GeoIP{
		{CountryCode: "CN", CIDRs: []rules.CIDR{{IP: []byte{ip, 0, 2, 0}, Prefix: 24}}},
		{CountryCode: "PRIVATE", CIDRs: []rules.CIDR{{IP: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}}
	siteList := rules.GeoSiteList{Entries: []rules.GeoSite{
		{CountryCode: "CN", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "cn.example"}}},
		{CountryCode: "CATEGORY-ADS-ALL", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "ads.example"}}},
		{CountryCode: "AI", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "ai.example"}}},
	}}
	data := rules.EncodeGeoIPList(ipList)
	for name, contents := range map[string][]byte{"geoip.dat": data, "geosite.dat": rules.EncodeGeoSiteList(siteList),
		"rules-manifest.json": []byte(fmt.Sprintf(`{"geoipSha256":"%x"}`, sha256.Sum256(data)))} {
		if err := state.WriteAtomic(filepath.Join(dir, name), contents, 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInstallClientPublishesMissingRulesBeforeActivation(t *testing.T) {
	names := []string{"cn-nft.cache", "geoip-lite.dat", "geosite-lite.dat"}
	for _, missing := range append([]string{"all"}, names...) {
		t.Run(missing, func(t *testing.T) {
			a, runner := newApp(t)
			dir := a.Opts.RulesDir
			writeAssets(t, dir, false)
			if missing != "all" {
				ip, site := filepath.Join(dir, "geoip.dat"), filepath.Join(dir, "geosite.dat")
				if _, err := rules.CompileCNSet(ip, filepath.Join(dir, "rules-manifest.json"), false, filepath.Join(dir, names[0])); err != nil {
					t.Fatal(err)
				}
				if _, err := rules.CompileLiteGeo(ip, site, nil, nil, dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, missing)); err != nil {
					t.Fatal(err)
				}
			}

			a.ValidateConfig = func(_ context.Context, _ *state.State, _ string, targets []txn.Target) error {
				xray := slices.IndexFunc(targets, func(t txn.Target) bool {
					return t.Path == filepath.Join(a.Opts.EtcDir, "xray-client.json")
				})
				for _, name := range names {
					asset := slices.IndexFunc(targets, func(t txn.Target) bool {
						return t.Path == filepath.Join(dir, name) && len(t.Content) != 0
					})
					if asset < 0 || xray < 0 || asset >= xray {
						t.Errorf("%s must be staged ahead of the live configs", name)
					}
					if missing == "all" || missing == name {
						if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("%s appeared in RulesDir before commit: %v", name, err)
						}
					}
				}
				return nil
			}
			started := false
			runner.onXrayRestart = func() error {
				started = true
				for _, name := range names {
					info, err := os.Stat(filepath.Join(dir, name))
					if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
						t.Errorf("%s was not published before Xray restart: %v", name, err)
						return errors.New("missing Xray rule asset")
					}
				}
				return nil
			}
			installClient(t, a)
			if !started {
				t.Fatal("install never restarted Xray")
			}
		})
	}
}

func TestApplyCompilesAndRollsBack(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	installClient(t, a)
	cache := filepath.Join(a.Opts.RulesDir, "cn-nft.cache")
	config := filepath.Join(a.Opts.EtcDir, "nft-vey.conf")
	if !bytes.Contains(read(t, config), []byte("192.0.2.0/24")) {
		t.Fatal("render did not incorporate compiled cache")
	}
	if err := a.RoutingRuleAdd(ctx, state.RoutingRule{Domain: []string{"geosite:ai"}, Outbound: "direct"}); err != nil {
		t.Fatal(err)
	}
	lite := filepath.Join(a.Opts.RulesDir, "geosite-lite.dat")
	decoded, err := rules.DecodeGeoSiteList(read(t, lite))
	if err != nil || len(decoded.Entries) != 2 {
		t.Fatal("required routing tag did not enter lite assets")
	}
	original := map[string][]byte{}
	for _, path := range []string{a.Txn.StatePath, cache, config, filepath.Join(a.Opts.RulesDir, "geoip-lite.dat")} {
		original[path] = read(t, path)
	}
	writeAssets(t, a.Opts.RulesDir, true)
	runner.failOnce = true
	err = a.IPv6Set(ctx, true)
	if err == nil || !strings.Contains(err.Error(), "service activation failed: restart vey-xray.service failed") ||
		strings.Contains(err.Error(), nodeUUID) {
		t.Fatal("activation did not report the failed service without exposing the runner diagnostic")
	}
	for path, want := range original {
		if !bytes.Equal(read(t, path), want) {
			t.Errorf("rollback did not restore %s", filepath.Base(path))
		}
	}
	if _, err := os.Stat(filepath.Join(a.Txn.TxnDir, "journal.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recoverable activation failure left a journal")
	}
	a.ValidateConfig = func(context.Context, *state.State, string, []txn.Target) error { return errors.New(nodeUUID) }
	if err := a.Apply(ctx); err == nil || strings.Contains(err.Error(), nodeUUID) || !bytes.Equal(read(t, cache), original[cache]) {
		t.Fatal("validator failure modified live assets or exposed diagnostic")
	}
	a.ValidateConfig = nil
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(read(t, config), []byte("198.0.2.0/24")) {
		t.Fatal("retry did not install updated rule assets")
	}
}

func TestApplyDiscoversClientLANIP(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skip("local interfaces are unavailable")
	}
	// The loopback address tests discovery without changing the host network.
	const ip = "127.0.0.1"
	const cidr = "127.0.0.0/30"
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || prefix.Addr().String() != ip {
				continue
			}
			a, _ := newApp(t)
			st := &state.State{SchemaVersion: 2, Role: "client",
				Client: &state.ClientConfig{LanInterface: iface.Name, LanCIDR: cidr}}
			if err := state.Save(a.Txn.StatePath, st); err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(context.Background()); err != nil {
				t.Fatal(err)
			}
			mosdns := read(t, filepath.Join(a.Opts.EtcDir, "mosdns-client.yaml"))
			if bytes.Count(mosdns, []byte(`listen: "127.0.0.1:53"`)) != 2 {
				t.Fatal("Apply did not bind both DNS listeners to the local interface address")
			}
			return
		}
	}
	t.Skip("no local IPv4 loopback address")
}

func TestNodeImportRoutingAndSwitches(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	installClient(t, a)
	vless := "vless://" + nodeUUID + "@one.example:443?type=xhttp&security=tls&path=%2Fdemo"
	if err := a.NodeImport(ctx, "one", vless, true, true, "override.example"); err != nil {
		t.Fatal(err)
	}
	vmess := `{"v":"2","add":"two.example","port":"8443","id":"` + nodeUUID +
		`","net":"ws","host":"dns.example","path":"/ws","tls":"tls","aid":0}`
	if err := a.NodeImport(ctx, "two", "vmess://"+base64.RawStdEncoding.EncodeToString([]byte(vmess)), false, false, ""); err != nil {
		t.Fatal(err)
	}
	st, err := a.load()
	if err != nil || st.Client.Nodes[0].HasDoH || st.Client.Nodes[0].SNI != "override.example" ||
		st.Client.Nodes[1].Protocol != "vmess" || !st.Client.Nodes[1].TLS || st.Client.Nodes[1].WSHost != "dns.example" {
		t.Fatalf("imported node configuration incorrect: %v", err)
	}
	if err := a.RoutingGroupAdd(ctx, state.PolicyGroup{Tag: "ai", Nodes: []string{"one", "two"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.RoutingRuleAdd(ctx, state.RoutingRule{Domain: []string{"geosite:ai"}, Group: "ai"}); err != nil {
		t.Fatal(err)
	}
	if err := a.RoutingRuleDel(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := a.NodeDel(ctx, "one", "two"); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func() error{
		func() error { return a.IPv6Set(ctx, true) },
		func() error { return a.AdblockSet(ctx, true) },
		func() error { return a.AdblockAllow(ctx, "allowed.example", true) },
		func() error { return a.AdblockBlock(ctx, "blocked.example", true) },
		func() error {
			return a.PerfSet(ctx, func(cfg *state.PerfConfig) { cfg.CAKE = true; cfg.CAKEBandwidth = "100mbit" })
		},
		func() error {
			return a.UISet(ctx, func(cfg *state.UIConfig) { cfg.Enabled, cfg.PasswordHash = true, hash })
		},
		func() error {
			return a.DDNSSet(ctx, func(cfg *state.DDNSConfig) {
				cfg.Enabled, cfg.IPv4, cfg.Domain, cfg.TokenFile, cfg.Token = true, true, "ddns.example", a.Opts.EtcDir+"/token", token
			})
		},
		func() error { return a.AutoUpdateSet(ctx, func(cfg *state.AutoUpdateConfig) { cfg.Enabled = true }) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
	}
	report, err := a.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !report.IPv6 || !report.UI || !report.DDNS || !report.AutoUpdate || !report.Client.Adblock || !report.Client.Perf.CAKE ||
		report.Client.PrimaryTag != "two" || report.Client.Groups != 1 || report.Client.Nodes != 1 {
		t.Fatal("status did not reflect committed feature changes")
	}
	body, _ := json.Marshal(report)
	for _, secret := range []string{nodeUUID, token, hash} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatal("status exposed a credential")
		}
	}
	group, err := a.RoutingList(ctx)
	if err != nil || len(group.Rules) != 0 || len(group.Groups[0].Nodes) != 1 || group.Groups[0].Nodes[0] != "two" {
		t.Fatal("replacement node did not update routing group")
	}
}

func TestConcurrentEditsPreserveBothChanges(t *testing.T) {
	a, _ := newApp(t)
	installServer(t, a)
	ctx := context.Background()
	results := make(chan error, 2)
	go func() { results <- a.UserAdd(ctx, "one", "") }()
	go func() { results <- a.UserAdd(ctx, "two", "") }()
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	users, err := a.UserList(ctx)
	if err != nil || len(users) != 2 {
		t.Fatal("one concurrent transaction lost the other edit")
	}
}

func TestRulesUpdateCompilesReloadsAndRollsBack(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	src := t.TempDir()
	writeAssets(t, src, false)
	for name, body := range map[string]string{"direct-list.txt": "domain:example.com\n", "cn.txt": "192.0.2.0/24\n"} {
		if err := state.WriteAtomic(filepath.Join(src, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"geoip.dat", "geosite.dat", "direct-list.txt", "cn.txt"}
	writeChecksums := func() {
		for _, name := range names {
			sum := sha256.Sum256(read(t, filepath.Join(src, name)))
			if err := state.WriteAtomic(filepath.Join(src, name+".sha256sum"), []byte(fmt.Sprintf("%x\n", sum)), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeChecksums()
	if _, err := a.RulesUpdate(ctx, updater.RulesOptions{OfflineDir: src}, true); err != nil {
		t.Fatal(err)
	}
	lite := filepath.Join(a.Opts.RulesDir, "geoip-lite.dat")
	if _, err := os.Stat(lite); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("no-apply unexpectedly rendered lite assets")
	}
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(a.Opts.RulesDir, "geoip.dat")
	manifest := filepath.Join(a.Opts.RulesDir, "rules-manifest.json")
	previous := map[string][]byte{lite: read(t, lite), rulesPath: read(t, rulesPath), manifest: read(t, manifest)}
	writeAssets(t, src, true)
	writeChecksums()
	runner.failOnce = true
	if _, err := a.RulesUpdate(ctx, updater.RulesOptions{OfflineDir: src}, false); err == nil {
		t.Fatal("expected rule activation failure")
	}
	for path, content := range previous {
		if !bytes.Equal(read(t, path), content) {
			t.Errorf("%s was not rolled back", filepath.Base(path))
		}
	}
	if _, err := a.RulesUpdate(ctx, updater.RulesOptions{OfflineDir: src}, false); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(read(t, lite), previous[lite]) {
		t.Fatal("updated sources did not reach the lite rule assets")
	}
}

func TestRproxyManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	req := RproxyEnableRequest{ServerHost: "relay.example", ServerPort: 443, UUID: nodeUUID}
	if err := a.RproxyEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyAdd(ctx, "home", 18443, "127.0.0.1", 18443, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyAdd(ctx, "dns", 18443, "127.0.0.1", 53, "udp", ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tag, proto, want string
		port                   int
	}{
		{"home", "different", "tcp", "unique", 9000},
		{"different", "home", "tcp", "unique", 9000},
		{"other", "other", "tcp,udp", "port conflict", 18443},
	} {
		err := a.RproxyAdd(ctx, tc.name, tc.port, "127.0.0.1", 80, tc.proto, tc.tag)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %s, got %v", tc.want, err)
		}
	}
	list, err := a.RproxyList(ctx)
	if err != nil || !list.Enabled || list.SNI != req.ServerHost || list.Security != "tls" ||
		len(list.Mappings) != 2 || list.Mappings[0].Proto != "tcp" || list.Mappings[0].Tag != "home" {
		t.Fatalf("unexpected rproxy configuration: %v", err)
	}
	if err := a.RproxyDisable(ctx); err != nil {
		t.Fatal(err)
	}
	list, err = a.RproxyList(ctx)
	if err != nil || list.Enabled || len(list.Mappings) != 2 {
		t.Fatalf("disable lost mappings or left rproxy enabled: %v", err)
	}
	req.Security = "none"
	if err := a.RproxyEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyDel(ctx, "dns"); err != nil {
		t.Fatal(err)
	}
	list, err = a.RproxyList(ctx)
	if err != nil || !list.Enabled || len(list.Mappings) != 1 || list.Security != "none" || list.SNI != "" {
		t.Fatalf("unexpected rproxy configuration after re-enable and delete: %v", err)
	}
	status, err := a.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{list, status} {
		data, err := json.Marshal(value)
		if err != nil || bytes.Contains(data, []byte(nodeUUID)) {
			t.Fatal("rproxy list or status exposed a UUID")
		}
	}
}

func forwardingCert(t *testing.T, dir string, serial int64) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "home.example"}, DNSNames: []string{"home.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chainPath, keyPath, zipPath := dir+"/fullchain.pem", dir+"/privkey.pem", dir+"/cert.zip"
	for path, block := range map[string]*pem.Block{
		chainPath: {Type: "CERTIFICATE", Bytes: der},
		keyPath:   {Type: "EC PRIVATE KEY", Bytes: private},
	} {
		if err := state.WriteAtomic(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cert.ExportZip(chainPath, keyPath, zipPath); err != nil {
		t.Fatal(err)
	}
	return chainPath, keyPath, zipPath
}

func TestFwdManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	chain, key, archive := forwardingCert(t, t.TempDir(), 1)
	req := FwdEnableRequest{Domain: "home.example", PublicHost: "public.example", PublicPort: 443, ZipPath: archive}
	for i, which := range []string{"fwd0", "fwd1"} {
		t.Run(which, func(t *testing.T) {
			if err := a.FwdEnable(ctx, which, req); err != nil {
				t.Fatal(err)
			}
			st, err := a.load()
			if err != nil {
				t.Fatal(err)
			}
			slot, err := fwdSlot(st, which)
			if err != nil || (*slot).Path != "/"+which || (*slot).ListenPort != 18443+i {
				t.Fatalf("forwarding defaults not persisted: %v", err)
			}
			base := filepath.Join(a.Opts.EtcDir, "ssl", which)
			if (*slot).Cert.CertFile != base+"-fullchain.pem" || (*slot).Cert.KeyFile != base+"-privkey.pem" {
				t.Fatal("state did not reference permanent certificate locations")
			}
			for _, file := range []struct {
				path, source string
				mode         os.FileMode
			}{
				{base + "-fullchain.pem", chain, 0644}, {base + "-privkey.pem", key, 0600},
			} {
				info, err := os.Stat(file.path)
				if err != nil || info.Mode().Perm() != file.mode || !bytes.Equal(read(t, file.path), read(t, file.source)) {
					t.Fatalf("installed certificate material or mode incorrect: %v", err)
				}
			}
			if err := a.FwdUserAdd(ctx, which, "guest", nodeUUID); err != nil {
				t.Fatal(err)
			}
			list, err := a.FwdUserList(ctx, which)
			if err != nil || strings.Join(list, ",") != "main,guest" {
				t.Fatalf("forwarding list should contain only user IDs: %v", err)
			}
			share, err := a.FwdShow(ctx, which, "guest")
			if err != nil || share.Transport != "xhttp" {
				t.Fatalf("cannot show XHTTP link: %v", err)
			}
			link, err := url.Parse(share.Link)
			if err != nil || link.Scheme != "vless" || link.User.Username() != nodeUUID || link.Host != "public.example:443" ||
				link.Query().Get("path") != "/"+which || link.Query().Get("sni") != req.Domain {
				t.Fatal("incorrect XHTTP pairing link")
			}
			if err := a.FwdSetTransport(ctx, which, "tcp"); err != nil {
				t.Fatal(err)
			}
			share, err = a.FwdShow(ctx, which, "")
			if err != nil || share.Transport != "tcp" || !strings.Contains(share.Link, "type=tcp") ||
				strings.Contains(share.Link, "path=") || !strings.HasSuffix(share.Link, "#main") {
				t.Fatal("incorrect default-user TCP pairing link")
			}
			if err := a.FwdUserDel(ctx, which, "guest"); err != nil {
				t.Fatal(err)
			}
			if _, err := a.FwdShow(ctx, which, "guest"); err == nil {
				t.Fatal("deleted user still has a pairing link")
			}
			if err := a.FwdDisable(ctx, which); err != nil {
				t.Fatal(err)
			}
			if _, err := a.FwdShow(ctx, which, ""); err == nil {
				t.Fatal("disabled entry still returns a pairing link")
			}
		})
	}
}

func TestFwdCertificateRollback(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	chain, key, archive := forwardingCert(t, t.TempDir(), 1)
	req := FwdEnableRequest{Domain: "home.example", PublicHost: "public.example", PublicPort: 443, CertPath: chain, KeyPath: key, ZipPath: archive}
	if err := a.FwdEnable(ctx, "fwd0", req); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatal("ZIP and PEM options must be mutually exclusive")
	}
	req.ZipPath = ""
	if err := a.FwdEnable(ctx, "fwd0", req); err != nil {
		t.Fatal(err)
	}
	req.CertPath, req.KeyPath = "", ""
	if err := a.FwdEnable(ctx, "fwd0", req); err != nil {
		t.Fatalf("existing certificate pair was not reusable: %v", err)
	}
	_, _, req.ZipPath = forwardingCert(t, t.TempDir(), 2)
	req.Transport = "tcp"
	base := filepath.Join(a.Opts.EtcDir, "ssl", "fwd0")
	files := []string{a.Txn.StatePath, filepath.Join(a.Opts.EtcDir, "xray-client.json"), base + "-fullchain.pem", base + "-privkey.pem"}
	old := make([][]byte, len(files))
	for i, file := range files {
		old[i] = read(t, file)
	}
	a.ValidateConfig = func(context.Context, *state.State, string, []txn.Target) error { return errors.New(nodeUUID) }
	if err := a.FwdEnable(ctx, "fwd0", req); err == nil || strings.Contains(err.Error(), nodeUUID) {
		t.Fatal("validation failure was ignored or leaked credentials")
	}
	for i, file := range files {
		if !bytes.Equal(old[i], read(t, file)) {
			t.Fatalf("validation failure modified %s", filepath.Base(file))
		}
	}
	a.ValidateConfig = nil
	runner.failOnce = true
	if err := a.FwdEnable(ctx, "fwd0", req); err == nil || strings.Contains(err.Error(), nodeUUID) {
		t.Fatal("activation failure was ignored or leaked credentials")
	}
	for i, file := range files {
		if !bytes.Equal(old[i], read(t, file)) {
			t.Fatalf("rollback failed to restore %s", filepath.Base(file))
		}
	}
}

func TestRoutingGroupDelete(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	if err := a.NodeImport(ctx, "one", "vless://"+nodeUUID+"@one.example:443?type=tcp", true, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := a.RoutingGroupAdd(ctx, state.PolicyGroup{Tag: "media", Nodes: []string{"one"}}); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []state.RoutingRule{
		{Domain: []string{"full:media.example"}, Group: "media"},
		{Domain: []string{"full:media.example"}, Outbound: "media"},
	} {
		if err := a.RoutingRuleAdd(ctx, rule); err != nil {
			t.Fatal(err)
		}
		if err := a.RoutingGroupDel(ctx, "media"); err == nil || !strings.Contains(err.Error(), "referenced by rule 1") {
			t.Fatalf("referenced group deletion should identify the rule: %v", err)
		}
		if err := a.RoutingRuleDel(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.RoutingGroupDel(ctx, "media"); err != nil {
		t.Fatal(err)
	}
	routing, err := a.RoutingList(ctx)
	if err != nil || len(routing.Groups) != 0 {
		t.Fatalf("routing group still exists: %v", err)
	}
}

func TestLayeredRoutingManagement(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	installClient(t, a)
	for _, edit := range []func() error{
		func() error { return a.RoutingGroupAdd(ctx, state.PolicyGroup{Tag: "media"}) },
		func() error { return a.RoutingPresetSet(ctx, "ads", "", "media") },
		func() error { return a.RoutingLanAdd(ctx, "office", []string{"192.168.4.22"}, "media", "") },
		func() error {
			return a.RoutingRuleAdd(ctx, state.RoutingRule{Source: []string{"2001:db8::/64"}, Group: "media"})
		},
	} {
		if err := edit(); err != nil {
			t.Fatal(err)
		}
	}
	presets, err := a.RoutingPresetList(ctx)
	if err != nil || len(presets) != 1 || presets[0].Name != "ads" || presets[0].Group != "media" {
		t.Fatalf("incorrect preset list: %v", err)
	}
	lan, err := a.RoutingLanList(ctx)
	if err != nil || len(lan) != 1 || len(lan[0].Source) != 1 || lan[0].Source[0] != "192.168.4.22" {
		t.Fatalf("incorrect LAN list: %v", err)
	}
	cfg, err := a.RoutingList(ctx)
	if err != nil || len(cfg.Rules) != 1 || len(cfg.Rules[0].Source) != 1 || cfg.Rules[0].Source[0] != "2001:db8::/64" {
		t.Fatalf("incorrect source-only rule: %v", err)
	}
	if !bytes.Contains(read(t, filepath.Join(a.Opts.RulesDir, "lite-manifest.json")), []byte("category-ads-all")) {
		t.Fatal("preset tag was not built into lite assets")
	}
	for _, tc := range []struct {
		want string
		edit func() error
	}{
		{"rule 1", func() error { return a.RoutingRuleDel(ctx, 1) }},
		{"preset 1", func() error { return a.RoutingPresetSet(ctx, "ads", "block", "") }},
		{"LAN rule 1", func() error { return a.RoutingLanDel(ctx, "office") }},
	} {
		err := a.RoutingGroupDel(ctx, "media")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected reference to %s: %v", tc.want, err)
		}
		if err := tc.edit(); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.RoutingGroupDel(ctx, "media"); err != nil {
		t.Fatal(err)
	}
	presets, err = a.RoutingPresetList(ctx)
	if err != nil || len(presets) != 1 || presets[0].Outbound != "block" || presets[0].Group != "" {
		t.Fatalf("preset set did not update the existing entry: %v", err)
	}
	if err := a.RoutingPresetDel(ctx, "ads"); err != nil {
		t.Fatal(err)
	}
	lan, err = a.RoutingLanList(ctx)
	if err != nil || len(lan) != 0 {
		t.Fatalf("LAN deletion did not persist: %v", err)
	}
	presets, err = a.RoutingPresetList(ctx)
	if err != nil || len(presets) != 0 {
		t.Fatalf("preset deletion did not persist: %v", err)
	}
}

func TestWireGuardHostsAndProxyOperations(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	req := WGEnableRequest{Endpoint: "wg.example", Subnet: "172.16.66.1/29"}
	if err := a.WGEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(a.Opts.EtcDir, "wg", "server.key")
	key := read(t, keyFile)
	if info, err := os.Stat(keyFile); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("WG private key file must be 0600")
	}
	if err := a.WGPeerAdd(ctx, "phone", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.WGPeerAdd(ctx, "other", "172.16.66.2/32", ""); err == nil {
		t.Fatal("duplicate peer address accepted")
	}
	if err := a.WGPeerAdd(ctx, "laptop", "", ""); err != nil {
		t.Fatal(err)
	}
	list, err := a.WGPeerList(ctx)
	if err != nil || len(list) != 2 || list[0].Address != "172.16.66.2/32" || list[1].Address != "172.16.66.3/32" {
		t.Fatalf("incorrect peer allocation: %v", err)
	}
	config, err := a.WGPeerShow(ctx, "phone")
	if err != nil || !strings.Contains(config, "PrivateKey = ") || !strings.Contains(config, "Endpoint = wg.example:51820") || strings.Contains(config, strings.TrimSpace(string(key))) {
		t.Fatal("missing peer config or server private key disclosed")
	}
	st, err := a.load()
	if err != nil {
		t.Fatal(err)
	}
	status, err := a.WGStatus(ctx)
	if err != nil || !status.Enabled || status.Peers != 2 {
		t.Fatal("missing WireGuard status")
	}
	summary, _ := json.Marshal([]any{list, status})
	if bytes.Contains(summary, []byte(st.Client.WireGuard.Peers[0].PrivateKey)) ||
		bytes.Contains(summary, []byte(strings.TrimSpace(string(key)))) {
		t.Fatal("WireGuard private key disclosed")
	}
	if err := a.WGPeerDel(ctx, "phone"); err != nil {
		t.Fatal(err)
	}
	if err := a.WGDisable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.WGEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(t, keyFile), key) {
		t.Fatal("server key changed after re-enable")
	}
	if err := a.HostsAdd(ctx, "Home.Example.", "192.168.4.5"); err != nil {
		t.Fatal(err)
	}
	if err := a.HostsAdd(ctx, "home.example", "192.168.4.6"); err == nil {
		t.Fatal("duplicate host accepted")
	}
	hosts, err := a.HostsList(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Domain != "home.example" {
		t.Fatal("missing host entry")
	}
	if err := a.HostsDel(ctx, "HOME.EXAMPLE."); err != nil {
		t.Fatal(err)
	}
	if err := a.ProxyRestart(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(runner.stops[len(runner.stops)-2:], ","); got != "vey-tproxy.service,vey-xray.service" {
		t.Fatalf("incorrect stop order: %s", got)
	}
}

func TestLandingRoleDeployment(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	_, _, archive := forwardingCert(t, t.TempDir(), 11)
	if err := a.InstallLanding(ctx, InstallLandingRequest{Config: state.LandingConfig{
		Domain: "landing.example", PublicPort: 2443, ConnectHost: "relay.example", ConnectPort: 3443,
	}, UUID: nodeUUID, Certificate: CertImportRequest{ZipPath: archive}}); err != nil {
		t.Fatal(err)
	}
	chainPath, keyPath := a.certPaths(state.CertConfig{})
	for path, mode := range map[string]os.FileMode{chainPath: 0644, keyPath: 0600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Fatal("landing certificate mode wrong")
		}
	}
	if err := a.LandingTCPSet(ctx, 443); err == nil {
		t.Fatal("colliding TCP port accepted")
	}
	if err := a.LandingTCPSet(ctx, 8443); err != nil {
		t.Fatal(err)
	}
	link, err := a.UserShow(ctx, "main")
	if err != nil || strings.Count(link, "vless://") != 2 || !strings.Contains(link, "relay.example:3443") ||
		!strings.Contains(link, "relay.example:8443") {
		t.Fatal("incorrect landing links")
	}
	if err := a.UserAdd(ctx, "guest", ""); err != nil {
		t.Fatal(err)
	}
	users, err := a.UserList(ctx)
	if err != nil || !slices.Contains(users, "guest") {
		t.Fatal("missing landing user")
	}
	if err := a.UserDel(ctx, "guest"); err != nil {
		t.Fatal(err)
	}
	if err := a.LandingTCPSet(ctx, 0); err != nil {
		t.Fatal(err)
	}
	link, err = a.UserShow(ctx, "main")
	if err != nil || strings.Count(link, "vless://") != 1 {
		t.Fatal("TCP link was not removed")
	}
	for _, unit := range runner.restarts {
		if unit != "vey-xray.service" {
			t.Fatalf("unexpected landing service %s", unit)
		}
	}
}

func TestRelayRoleDeployment(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	if err := a.InstallRelay(ctx, InstallRelayRequest{Config: state.RelayConfig{Engine: "nft"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.ForwardAdd(ctx, state.ForwardRule{Name: "web", ListenPort: 9443, TargetHost: "192.0.2.1", TargetPort: 443}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(runner.restarts, "vey-relay-nft.service") {
		t.Fatal("nft relay service was not activated")
	}
	if err := a.RproxyServerAdd(ctx, "home", 9443, "", ""); err == nil {
		t.Fatal("RproxyS mapping conflicts with existing forward")
	}
	chain, key, archive := forwardingCert(t, t.TempDir(), 20)
	req := RproxyServerEnableRequest{Domain: "relay.example", ListenPort: 443, PublicPort: 2443, UUID: nodeUUID,
		Certificate: CertImportRequest{CertPath: chain, KeyPath: key}}
	runner.failOnce = true
	if err := a.RproxyServerEnable(ctx, req); err == nil {
		t.Fatal("relay activation failure should propagate")
	}
	path := filepath.Join(a.Opts.EtcDir, "ssl", "rproxy-privkey.pem")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("certificate survived rollback")
	}
	req.Certificate = CertImportRequest{ZipPath: archive}
	if err := a.RproxyServerEnable(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyServerAdd(ctx, "home", 8443, "tcp,udp", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyServerAdd(ctx, "home", 8444, "tcp", ""); err == nil {
		t.Fatal("duplicate mapping accepted")
	}
	for _, getter := range []func(context.Context) (RproxyServerStatus, error){a.RproxyServerShow, a.RproxyServerList} {
		s, err := getter(ctx)
		data, _ := json.Marshal(s)
		if err != nil || !s.Enabled || len(s.Mappings) != 1 || bytes.Contains(data, []byte(nodeUUID)) {
			t.Fatal("invalid or leaking RproxyS summary")
		}
	}
	if err := a.RproxyServerDel(ctx, "home"); err != nil {
		t.Fatal(err)
	}
	if err := a.RproxyServerDisable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.ForwardDel(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(runner.stops, "vey-xray.service") || !slices.Contains(runner.stops, "vey-relay-nft.service") {
		t.Fatal("obsolete relay services were not stopped")
	}
}

func TestInstallClientProvisionsUICertificate(t *testing.T) {
	for _, existing := range []bool{false, true} {
		name := "new pair"
		if existing {
			name = "preserve existing pair"
		}
		t.Run(name, func(t *testing.T) {
			a, _ := newApp(t)
			chainPath, keyPath := a.certPaths(state.CertConfig{})
			var wantChain, wantKey []byte
			if existing {
				chain, key, _ := forwardingCert(t, t.TempDir(), 21)
				wantChain, wantKey = read(t, chain), read(t, key)
				if err := state.WriteAtomic(chainPath, wantChain, 0644); err != nil {
					t.Fatal(err)
				}
				if err := state.WriteAtomic(keyPath, wantKey, 0600); err != nil {
					t.Fatal(err)
				}
			}
			installClient(t, a)
			for path, mode := range map[string]os.FileMode{chainPath: 0644, keyPath: 0600} {
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
					t.Fatalf("certificate pair has incorrect permissions: %v", err)
				}
			}
			info, err := cert.Inspect(chainPath, keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if existing {
				if !bytes.Equal(wantChain, read(t, chainPath)) || !bytes.Equal(wantKey, read(t, keyPath)) {
					t.Fatal("install overwrote the existing certificate")
				}
			} else if !slices.Contains(info.DNSNames, "localhost") {
				t.Fatal("install did not provision the local certificate")
			}
		})
	}
}

func TestUISetProvisionsTLSAndRestarts(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	// This fixture represents a deployment created before automatic provisioning.
	st := &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.168.4.1/24",
	}}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	if err := a.UISet(ctx, func(ui *state.UIConfig) {
		ui.Enabled, ui.TLS, ui.Listen = true, true, "10.0.0.240"
	}); err != nil {
		t.Fatal(err)
	}
	chain, key, err := a.UITLSPaths()
	if err != nil {
		t.Fatal(err)
	}
	info, err := cert.Inspect(chain, key)
	if err != nil || info.Subject != "CN=10.0.0.240" {
		t.Fatalf("UI enable did not provision its listener certificate: %v", err)
	}
	if !slices.Contains(runner.restarts, "vey-ui.service") {
		t.Fatal("UI was not restarted")
	}
	runner.restarts = nil
	if err := a.UISet(ctx, func(ui *state.UIConfig) { ui.Listen = "127.0.0.1"; ui.PasswordHash = "new-hash" }); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(runner.restarts, "vey-ui.service") {
		t.Fatal("listener and password change did not restart UI")
	}
	a.KeepUIRunning = true
	runner.restarts = nil
	if err := a.UISet(ctx, func(ui *state.UIConfig) { ui.Port = 8081 }); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(runner.restarts, "vey-ui.service") {
		t.Fatal("KeepUIRunning did not suppress restart")
	}
}

func TestClientCertImportPromotesUIToHTTPS(t *testing.T) {
	a, runner := newApp(t)
	ctx := context.Background()
	installClient(t, a)
	if err := a.UISet(ctx, func(ui *state.UIConfig) { ui.Enabled = true }); err != nil {
		t.Fatal(err)
	}
	path, keyPath := a.certPaths(state.CertConfig{})
	old := read(t, path)
	_, _, archive := forwardingCert(t, t.TempDir(), 22)
	req := CertImportRequest{ZipPath: archive}
	runner.failOnce = true
	if err := a.CertImport(ctx, req); err == nil || !bytes.Equal(old, read(t, path)) {
		t.Fatal("failed import did not roll back the original certificate")
	}
	initial, err := a.load()
	if err != nil || initial.UI.TLS {
		t.Fatalf("failed import enabled TLS: %v", err)
	}
	runner.restarts = nil
	if err := a.CertImport(ctx, req); err != nil {
		t.Fatal(err)
	}
	st, err := a.load()
	if err != nil || !st.UI.TLS || bytes.Equal(old, read(t, path)) || !slices.Contains(runner.restarts, "vey-ui.service") {
		t.Fatalf("import did not replace the certificate and promote UI to TLS: %v", err)
	}
	for dest, mode := range map[string]os.FileMode{path: 0644, keyPath: 0600} {
		if info, err := os.Stat(dest); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("import wrote incorrect permissions: %v", err)
		}
	}
	summary, err := a.CertificateSummary(ctx)
	if err != nil || summary == nil || summary.Subject != "CN=home.example" || !slices.Equal(summary.DNSNames, []string{"home.example"}) {
		t.Fatalf("summary does not show the imported certificate: %v", err)
	}
	for _, keep := range []bool{false, true} {
		a.KeepUIRunning = keep
		runner.restarts = nil
		if err := a.CertImport(ctx, req); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(runner.restarts, "vey-ui.service") == keep {
			t.Fatal("certificate reload did not respect KeepUIRunning")
		}
	}
}

func TestNodeRenameCascadesAndRejectsCollisions(t *testing.T) {
	a, _ := newApp(t)
	ctx := context.Background()
	writeAssets(t, a.Opts.RulesDir, false)
	st := &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{
		LanInterface: "eth0", LanCIDR: "192.168.4.1/24", PrimaryTag: "old",
		Nodes: []state.NodeConfig{
			{Tag: "old", Domain: "old.example", Port: 443, UUID: nodeUUID, Path: "/xhttp"},
			{Tag: "west", Domain: "west.example", Port: 443, UUID: nodeUUID, Path: "/xhttp"},
		},
		Routing: &state.RoutingConfig{
			Groups:  []state.PolicyGroup{{Tag: "media", Nodes: []string{"old", "west"}}},
			Presets: []state.PresetRule{{Name: "ads", Outbound: "old"}},
			Lan:     []state.LanRule{{Name: "desk", Source: []string{"192.168.4.42"}, Outbound: "old"}},
			Rules:   []state.RoutingRule{{Domain: []string{"domain:example.com"}, Outbound: "old"}, {Group: "old"}},
		},
	}}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"", "old", "west", "media", "direct", "proxy", "block"} {
		if err := a.NodeRename(ctx, "old", tag); err == nil {
			t.Errorf("accepted invalid new tag %q", tag)
		}
	}
	if err := a.NodeRename(ctx, "missing", "east"); err == nil {
		t.Fatal("renamed nonexistent node")
	}
	if err := a.NodeRename(ctx, "old", "east"); err != nil {
		t.Fatal(err)
	}
	got, err := state.Load(a.Txn.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	c, routing := got.Client, got.Client.Routing
	if c.PrimaryTag != "east" || c.Nodes[0].Tag != "east" || c.Nodes[0].UUID != nodeUUID ||
		!slices.Equal(routing.Groups[0].Nodes, []string{"east", "west"}) ||
		routing.Presets[0].Outbound != "east" || routing.Lan[0].Outbound != "east" ||
		routing.Rules[0].Outbound != "east" || routing.Rules[1].Group != "east" {
		t.Fatal("rename did not preserve the node and cascade references")
	}
	xray := read(t, filepath.Join(a.Opts.EtcDir, "xray-client.json"))
	if !bytes.Contains(xray, []byte(`"user": "east"`)) || bytes.Contains(xray, []byte(`"user": "old"`)) {
		t.Fatal("probe accounts were not rebuilt")
	}
}

func TestNodeSummaryPathTLSAndRedaction(t *testing.T) {
	st := &state.State{Client: &state.ClientConfig{Nodes: []state.NodeConfig{
		{Tag: "secure", Path: "/xhttp", TLS: true, UUID: "01234567-89ab-4cde-8123-456789abcdef"},
		{Tag: "plain", Path: "/01234567-89ab-4cde-8123-456789abcdef"},
	}}}
	list := nodeSummaries(st)
	if list[0].Path != "/xhttp" || !list[0].TLS || list[1].TLS || list[1].Path != "/***" {
		t.Fatal("node summary did not preserve public settings and redact the path")
	}
	payload, err := json.Marshal(list)
	if err != nil || bytes.Contains(payload, []byte(st.Client.Nodes[0].UUID)) || bytes.Contains(payload, []byte(`"uuid"`)) ||
		!bytes.Contains(payload, []byte(`"tls":false`)) || !bytes.Contains(payload, []byte(`"path":"/xhttp"`)) {
		t.Fatal("invalid public node summary JSON")
	}
}
