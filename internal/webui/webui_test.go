package webui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stuinx/vey/internal/app"
	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/render"
	"github.com/stuinx/vey/internal/rules"
	"github.com/stuinx/vey/internal/speedtest"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

const (
	secretUUID = "01234567-89ab-4cde-8123-456789abcdef"
	token      = "private-cloud-token"
	key        = "private-wireguard-key"
)

type runner struct {
	mu         sync.Mutex
	uiRestarts int
}

func (*runner) DaemonReload(context.Context) error             { return nil }
func (*runner) Enable(context.Context, string) error           { return nil }
func (*runner) Disable(context.Context, string) error          { return nil }
func (*runner) Stop(context.Context, string) error             { return nil }
func (*runner) IsActive(context.Context, string) (bool, error) { return true, nil }
func (r *runner) Restart(_ context.Context, name string) error {
	if name == "vey-ui.service" {
		r.mu.Lock()
		r.uiRestarts++
		r.mu.Unlock()
	}
	return nil
}

func webFixture(t *testing.T, withAuth bool) (*app.App, *state.State, *runner) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &runner{}
	a := &app.App{Version: "web-test", Runner: r, Opts: render.Options{SkipBootstrap: true, EtcDir: dir + "/etc",
		SystemdDir: dir + "/systemd", SysctlDir: dir + "/sysctl", RulesDir: dir + "/rules",
		NginxConfPath: dir + "/nginx.conf", NginxSiteDir: dir + "/www", UnboundConfPath: dir + "/unbound.conf",
		UnboundDefaultPath: dir + "/unbound"},
		Txn: txn.Manager{StatePath: dir + "/state.json", StatePrevPath: dir + "/state.prev.json",
			TxnDir: dir + "/txn", LockPath: dir + "/txn/lock"},
		Dialer: func(_ context.Context, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "two.") {
				return nil, errors.New(secretUUID + token)
			}
			one, other := net.Pipe()
			other.Close()
			return one, nil
		},
	}
	st := &state.State{SchemaVersion: 2, Role: "client", Client: &state.ClientConfig{LanInterface: "eth0",
		LanCIDR: "192.168.10.1/24", PrimaryTag: "one",
		Nodes: []state.NodeConfig{
			{Tag: "one", Domain: "one.example", Port: 443, UUID: secretUUID, Protocol: "vless", Transport: "tcp"},
			{Tag: "two", Domain: "two.example", Port: 443, UUID: secretUUID, Protocol: "vless", Transport: "tcp"},
		},
		WireGuard: &state.WireGuardConfig{PrivateKey: key},
	}, DDNS: &state.DDNSConfig{Token: token}, UI: &state.UIConfig{Enabled: true, Listen: "127.0.0.1", Port: 8080}}
	if withAuth {
		hash, err := HashPassword("fixture-password")
		if err != nil {
			t.Fatal(err)
		}
		st.UI.AuthUser, st.UI.PasswordHash = "admin", hash
	}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	return a, st, r
}

func call(t *testing.T, h http.Handler, method, path, input string, csrf bool, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(input))
	r.RemoteAddr = "127.0.0.1:64119"
	if csrf {
		r.Header.Set("X-Requested-With", "vey-ui")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func requireCode(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status = %d, want %d (%s)", w.Code, want, w.Body.String())
	}
}

func TestEmbeddedAssets(t *testing.T) {
	h := NewDemoHandler()
	for _, test := range []struct{ path, kind, snippet string }{
		{"/", "text/html", "节点管理"}, {"/style.css", "text/css", "#343a40"},
		{"/app.js", "text/javascript", "X-Requested-With"},
	} {
		res := call(t, h, "GET", test.path, "", false, nil)
		requireCode(t, res, 200)
		if !strings.HasPrefix(res.Header().Get("Content-Type"), test.kind) || !strings.Contains(res.Body.String(), test.snippet) {
			t.Fatalf("incorrect embedded asset %s", test.path)
		}
		head := call(t, h, "HEAD", test.path, "", false, nil)
		requireCode(t, head, 200)
		if head.Body.Len() != 0 || head.Header().Get("Content-Type") != res.Header().Get("Content-Type") {
			t.Fatalf("invalid HEAD response for %s", test.path)
		}
	}
	requireCode(t, call(t, h, "GET", "/assets/", "", false, nil), 404)
}

func TestPasswordHash(t *testing.T) {
	hash, err := HashPassword("example password")
	if err != nil || !strings.HasPrefix(hash, "sha256$") || !VerifyPassword("example password", hash) ||
		VerifyPassword("wrong password", hash) || VerifyPassword("example password", hash+"00") ||
		VerifyPassword("", "") || VerifyPassword("example password", "sha256$test$invalid") {
		t.Fatal("invalid password verification result")
	}
	other, err := HashPassword("example password")
	if err != nil || hash == other {
		t.Fatal("password hashing did not generate a unique salt")
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("empty password accepted")
	}
}

func TestLoginLogoutCSRFAndRedaction(t *testing.T) {
	a, st, _ := webFixture(t, true)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, call(t, h, "GET", "/api/status", "", false, nil), 401)
	requireCode(t, call(t, h, "POST", "/api/login", `{"username":"admin","password":"fixture-password"}`, false, nil), 403)
	requireCode(t, call(t, h, "POST", "/api/login", `{"username":"admin","password":"bad"}`, true, nil), 401)
	login := call(t, h, "POST", "/api/login", `{"username":"admin","password":"fixture-password"}`, true, nil)
	requireCode(t, login, 200)
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Value == "" {
		t.Fatal("login did not set a protected cookie")
	}
	cookie := cookies[0]
	for _, path := range []string{"/", "/api/status", "/api/nodes", "/api/session", "/api/dns", "/api/cert"} {
		response := call(t, h, "GET", path, "", false, cookie)
		requireCode(t, response, 200)
		for _, secret := range []string{secretUUID, token, key, st.UI.PasswordHash, "fixture-password", cookie.Value} {
			if strings.Contains(response.Body.String(), secret) {
				t.Fatalf("%s leaked a confidential value", path)
			}
		}
	}
	requireCode(t, call(t, h, "POST", "/api/apply", "", false, cookie), 403)
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/logout", nil)
	r.Header.Set("Origin", "https://other.example")
	r.Header.Set("X-Requested-With", "vey-ui")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireCode(t, w, 403)
	requireCode(t, call(t, h, "POST", "/api/logout", "", true, cookie), 200)
	requireCode(t, call(t, h, "GET", "/api/status", "", false, cookie), 401)
}

func TestLoopbackAuthenticationPolicy(t *testing.T) {
	a, _, _ := webFixture(t, false)
	if _, err := NewHandler(a, Options{ListenAddr: "0.0.0.0:8080"}); err == nil {
		t.Fatal("unauthenticated non-loopback UI accepted")
	}
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, call(t, h, "GET", "/api/status", "", false, nil), 200)
	r := httptest.NewRequest("GET", "http://other.example/api/status", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireCode(t, w, 403)
}

func TestLiveApplyNodesAndRules(t *testing.T) {
	a, _, runner := webFixture(t, false)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []struct{ method, path, data string }{
		{"POST", "/api/nodes/use", `{"tag":"two"}`},
		{"POST", "/api/routing/rules", `{"domain":["full:office.example"],"outbound":"direct"}`},
		{"DELETE", "/api/routing/rules", `{"index":1}`},
		{"POST", "/api/ipv6", `{"enabled":true}`},
		{"POST", "/api/adblock", `{"list":"allow","domain":"office.example","add":true}`},
		{"POST", "/api/perf", `{"cake":true,"cakeBandwidth":"500mbit"}`},
		{"POST", "/api/apply", ""},
	} {
		requireCode(t, call(t, h, cmd.method, cmd.path, cmd.data, true, nil), 200)
	}
	live, err := state.Load(a.Txn.StatePath)
	if err != nil || live.Client.PrimaryTag != "two" || !live.IPv6 || len(live.Client.Routing.Rules) != 0 ||
		!live.Client.Perf.CAKE || len(live.Client.Adblock.Allow) != 1 {
		t.Fatalf("web mutations were not persisted: %v", err)
	}
	if runner.uiRestarts != 0 {
		t.Fatal("a web request restarted its own UI service")
	}
	unit, err := os.ReadFile(filepath.Join(a.Opts.SystemdDir, "vey-ui.service"))
	if err != nil || !bytes.Contains(unit, []byte("ui serve --listen 127.0.0.1:8080 --state ")) {
		t.Fatalf("UI service was not rendered: %v", err)
	}
	mosdns, err := os.ReadFile(filepath.Join(a.Opts.EtcDir, "mosdns-client.yaml"))
	if err != nil || !bytes.Contains(mosdns, []byte("query_summary vey-query")) || !bytes.Contains(mosdns, []byte("/mosdns.log")) {
		t.Fatalf("query log source was not rendered: %v", err)
	}
	out := call(t, h, "POST", "/api/nodes/speedtest", "", true, nil)
	requireCode(t, out, 200)
	if !strings.Contains(out.Body.String(), "TCP failed") || strings.Contains(out.Body.String(), secretUUID) || strings.Contains(out.Body.String(), token) {
		t.Fatal("unexpected or unredacted speed results")
	}
	requireCode(t, call(t, h, "POST", "/api/ddns", `{"enabled":true}`, true, nil), 409)
	requireCode(t, call(t, h, "POST", "/api/ipv6", `{"enabled":true,"token":"invalid"}`, true, nil), 400)
}

func TestDNSLogsBoundedAndRedacted(t *testing.T) {
	a, _, _ := webFixture(t, false)
	path := filepath.Join(filepath.Dir(a.Txn.StatePath), "query.log")
	h, err := NewHandler(a, Options{DNSLogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	w := call(t, h, "GET", "/api/dns/logs", "", false, nil)
	requireCode(t, w, 200)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatal("missing file did not return an empty list")
	}
	var entries strings.Builder
	for i := 1; i <= 220; i++ {
		fmt.Fprintf(&entries, `{"ts":1760000000.25,"qname":"node-%d.example.","qtype":1,"rcode":0,"uqid":%d,"error":"%s"}`+"\n", i, i, key)
	}
	fmt.Fprintf(&entries, `{"qname":"%s.example","uqid":221,"msg":"vey-block","qtype":28,"rcode":3,"client":"%s"}`+"\n", token, secretUUID)
	fmt.Fprintf(&entries, `{"qname":"%s.example","uqid":221,"msg":"vey-query","qtype":28,"rcode":3}`+"\n", token)
	if err := state.WriteAtomic(path, []byte(entries.String()), 0600); err != nil {
		t.Fatal(err)
	}
	w = call(t, h, "GET", "/api/dns/logs", "", false, nil)
	requireCode(t, w, 200)
	var logs []DNSLog
	if err := json.Unmarshal(w.Body.Bytes(), &logs); err != nil || len(logs) != 200 {
		t.Fatalf("wrong DNS tail length: %d (%v)", len(logs), err)
	}
	if !logs[199].Blocked || logs[199].Domain != "***.example" || logs[199].Type != "AAAA" || logs[0].Domain != "node-22.example" {
		t.Fatal("unexpected DNS log order, redaction or block result")
	}
	for _, secret := range []string{secretUUID, token, key} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("DNS log leaked a confidential value")
		}
	}
}

func TestDemoMutationsAreInMemoryAndIsolated(t *testing.T) {
	h := NewDemoHandler()
	for _, action := range []struct{ method, path, data string }{
		{"POST", "/api/nodes/use", `{"tag":"singapore"}`},
		{"POST", "/api/routing/rules", `{"domain":["full:demo.example"],"group":"ai"}`},
		{"DELETE", "/api/routing/rules", `{"index":4}`},
		{"POST", "/api/perf", `{"cakeBandwidth":"300mbit"}`},
		{"POST", "/api/adblock", `{"enabled":false}`},
		{"POST", "/api/ddns", `{"enabled":false}`},
		{"POST", "/api/autoupdate", `{"enabled":false}`},
		{"POST", "/api/apply", ""},
	} {
		requireCode(t, call(t, h, action.method, action.path, action.data, true, nil), 200)
	}
	latest := call(t, h, "GET", "/api/status", "", false, nil)
	fresh := call(t, NewDemoHandler(), "GET", "/api/status", "", false, nil)
	for _, item := range []struct {
		w          *httptest.ResponseRecorder
		tag, speed string
		enabled    bool
	}{
		{latest, "singapore", "300mbit", false}, {fresh, "tokyo", "500mbit", true},
	} {
		var summary app.StatusReport
		if err := json.Unmarshal(item.w.Body.Bytes(), &summary); err != nil || summary.Client.PrimaryTag != item.tag ||
			summary.Client.Perf.CAKEBandwidth != item.speed || summary.DDNS != item.enabled || summary.Client.Adblock != item.enabled {
			t.Fatal("demo state did not reflect changes or leaked across handlers")
		}
	}
	logs := call(t, h, "GET", "/api/dns/logs", "", false, nil)
	if strings.Contains(logs.Body.String(), `"blocked":true`) {
		t.Fatal("demo log results did not reflect changed adblock setting")
	}
	probe := call(t, h, "POST", "/api/nodes/speedtest", "{}", true, nil)
	if probe.Code != 200 || strings.Count(probe.Body.String(), `"ok":true`) != 4 {
		t.Fatal("demo has no realistic probe results")
	}
}

func TestExpiredSession(t *testing.T) {
	a := &auth{user: "admin", sessions: make(map[[32]byte]time.Time)}
	request := httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookie, Value: strings.Repeat("X", 43)})
	key, _ := sessionKey(request)
	a.sessions[key] = time.Now().Add(-time.Second)
	if a.permitted(request) {
		t.Fatal("expired session accepted")
	}
}

func TestServerForwardsAndTLSCookie(t *testing.T) {
	a, st, _ := webFixture(t, true)
	st.Role, st.Client = "server", nil
	st.Server = &state.ServerConfig{Domain: "server.example", Port: 443, Path: "/tunnel", Users: []state.User{{ID: "user-1", UUID: secretUUID}}}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "https://server.example/api/login",
		strings.NewReader(`{"username":"admin","password":"fixture-password"}`))
	r.Header.Set("X-Requested-With", "vey-ui")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	requireCode(t, w, 200)
	cookie := w.Result().Cookies()[0]
	if !cookie.Secure {
		t.Fatal("TLS login did not mark the cookie Secure")
	}
	forward := `{"name":"nas","listenPort":8443,"targetHost":"192.0.2.11","targetPort":443,"proto":"tcp"}`
	requireCode(t, call(t, h, "POST", "/api/forwards", forward, true, cookie), 200)
	list := call(t, h, "GET", "/api/forwards", "", false, cookie)
	requireCode(t, list, 200)
	if !strings.Contains(list.Body.String(), "nas") || strings.Contains(list.Body.String(), secretUUID) {
		t.Fatal("forward listing is incorrect")
	}
	requireCode(t, call(t, h, "DELETE", "/api/forwards", `{"name":"nas"}`, true, cookie), 200)
	after, err := state.Load(a.Txn.StatePath)
	if err != nil || len(after.Server.Forwards) != 0 {
		t.Fatal("forward delete did not persist")
	}
}

func TestWebStatusForLandingAndRelay(t *testing.T) {
	for _, deployment := range []*state.State{
		{SchemaVersion: 2, Role: "landing", Landing: &state.LandingConfig{Domain: "home.example", Path: "/x", Users: []state.User{{ID: "test", UUID: secretUUID}}}},
		{SchemaVersion: 2, Role: "relay", Relay: &state.RelayConfig{RproxyS: &state.RproxyServerConfig{Enabled: true, ListenPort: 443, UUID: secretUUID}}},
	} {
		t.Run(deployment.Role, func(t *testing.T) {
			a, _, _ := webFixture(t, false)
			if err := state.Save(a.Txn.StatePath, deployment); err != nil {
				t.Fatal(err)
			}
			h, err := NewHandler(a, Options{ListenAddr: "127.0.0.1:8080"})
			if err != nil {
				t.Fatal(err)
			}
			res := call(t, h, http.MethodGet, "/api/status", "", false, nil)
			if res.Code != 200 || strings.Contains(res.Body.String(), secretUUID) || !strings.Contains(res.Body.String(), `"`+deployment.Role+`":{`) {
				t.Fatal("missing role status or exposed UUID")
			}
		})
	}
}

type apiCase struct {
	method, path, body string
	status             int
	contains           string
}

func exerciseM8(t *testing.T, h http.Handler, cases []apiCase) {
	t.Helper()
	for _, tc := range cases {
		res := call(t, h, tc.method, "/api/"+tc.path, tc.body, true, nil)
		if res.Code != tc.status || (tc.contains != "" && !strings.Contains(res.Body.String(), tc.contains)) {
			t.Fatalf("%s %s got %d, wanted %d and expected content %q (%s)", tc.method, tc.path, res.Code, tc.status, tc.contains, res.Body.String())
		}
		for _, secret := range []string{secretUUID, token, key} {
			if strings.Contains(res.Body.String(), secret) {
				t.Fatal("API exposed a credential")
			}
		}
	}
}

func TestM8LiveRoutingAndAccess(t *testing.T) {
	a, st, _ := webFixture(t, false)
	st.Client.WireGuard = nil
	st.Client.Fwd0 = &state.FwdConfig{Transport: "xhttp"}
	st.Client.RproxyC = &state.RproxyConfig{UUID: secretUUID}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	ip := rules.EncodeGeoIPList(rules.GeoIPList{Entries: []rules.GeoIP{
		{CountryCode: "CN", CIDRs: []rules.CIDR{{IP: []byte{192, 0, 2, 0}, Prefix: 24}}},
		{CountryCode: "PRIVATE", CIDRs: []rules.CIDR{{IP: []byte{10, 0, 0, 0}, Prefix: 8}}},
	}})
	site := rules.EncodeGeoSiteList(rules.GeoSiteList{Entries: []rules.GeoSite{
		{CountryCode: "CN", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "cn.example"}}},
		{CountryCode: "CATEGORY-ADS-ALL", Domains: []rules.Domain{{Type: rules.RootDomain, Value: "ads.example"}}},
	}})
	for name, data := range map[string][]byte{"geoip.dat": ip, "geosite.dat": site,
		"rules-manifest.json": []byte(fmt.Sprintf(`{"geoipSha256":"%x"}`, sha256.Sum256(ip)))} {
		if err := state.WriteAtomic(filepath.Join(a.Opts.RulesDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	reboots := 0
	a.Reboot = func(context.Context) error { reboots++; return nil }
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, call(t, h, "POST", "/api/reboot", `{"confirm":true}`, false, nil), 403)
	exerciseM8(t, h, []apiCase{
		{"GET", "kernel", "", 200, `"arch"`},
		{"POST", "proxy", `{"action":"stop"}`, 200, ""},
		{"POST", "proxy", `{"action":"start"}`, 200, ""},
		{"POST", "proxy", `{"action":"restart"}`, 200, ""},
		{"POST", "reboot", `{}`, 400, ""},
		{"POST", "reboot", `{"confirm":false}`, 400, ""},
		{"POST", "reboot", `{"confirm":true}`, 200, ""},
		{"GET", "routing", "", 200, `"presetCatalog"`},
		{"POST", "routing/groups", `{"tag":"media","nodes":["one"]}`, 200, ""},
		{"POST", "routing/presets", `{"name":"ads","group":"media"}`, 200, ""},
		{"POST", "routing/lan", `{"name":"office","source":["192.168.10.10"],"group":"media"}`, 200, ""},
		{"POST", "routing/rules", `{"source":["2001:db8::/64"],"outbound":"direct"}`, 200, ""},
		{"GET", "routing", "", 200, "2001:db8::/64"},
		{"DELETE", "routing/groups", `{"tag":"media"}`, 409, ""},
		{"DELETE", "routing/presets", `{"name":"ads"}`, 200, ""},
		{"DELETE", "routing/groups", `{"tag":"media"}`, 409, ""},
		{"DELETE", "routing/lan", `{"name":"office"}`, 200, ""},
		{"DELETE", "routing/groups", `{"tag":"media"}`, 200, ""},
		{"DELETE", "routing/rules", `{"index":1}`, 200, ""},
		{"POST", "hosts", `{"domain":"printer.example","ip":"192.168.10.8"}`, 200, ""},
		{"GET", "hosts", "", 200, "printer.example"},
		{"DELETE", "hosts", `{"domain":"printer.example"}`, 200, ""},
		{"POST", "wg/toggle", `{"enabled":true,"endpoint":"wg.example"}`, 200, ""},
		{"POST", "wg/peers", `{"name":"mobile"}`, 200, ""},
		{"GET", "wg", "", 200, "172.16.66.2/32"},
		{"DELETE", "wg/peers", `{"name":"mobile"}`, 200, ""},
		{"POST", "wg/toggle", `{"enabled":false}`, 200, ""},
		{"POST", "wg/toggle", `{"enabled":true}`, 200, ""},
		{"GET", "wg", "", 200, `"enabled":true`},
		{"POST", "rproxy/mappings", `{"name":"home","extPort":8444,"targetHost":"127.0.0.1","targetPort":443}`, 200, ""},
		{"GET", "rproxy", "", 200, `"name":"home"`},
		{"DELETE", "rproxy/mappings", `{"name":"home"}`, 200, ""},
		{"POST", "rproxy/disable", `{}`, 200, ""},
		{"GET", "fwd", "", 200, `"fwd0"`},
		{"POST", "fwd/transport", `{"which":"fwd0","transport":"tcp"}`, 200, ""},
		{"GET", "fwd", "", 200, `"transport":"tcp"`},
		{"POST", "fwd/disable", `{"which":"fwd0"}`, 200, ""},
	})
	if reboots != 1 {
		t.Fatalf("reboot called %d times", reboots)
	}
}

func TestM8LiveRelayRproxy(t *testing.T) {
	a, _, _ := webFixture(t, false)
	st := &state.State{SchemaVersion: 2, Role: "relay", Relay: &state.RelayConfig{RproxyS: &state.RproxyServerConfig{
		Enabled: true, ListenPort: 443, UUID: secretUUID, Security: "none",
	}}}
	if err := state.Save(a.Txn.StatePath, st); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	exerciseM8(t, h, []apiCase{
		{"GET", "rproxy", "", 200, `"role":"relay"`},
		{"POST", "rproxy/mappings", `{"name":"home","extPort":8444,"proto":"tcp,udp"}`, 200, ""},
		{"GET", "rproxy", "", 200, `"extPort":8444`},
		{"DELETE", "rproxy/mappings", `{"name":"home"}`, 200, ""},
		{"POST", "rproxy/disable", "", 200, ""},
	})
}

func uploadFixture(t *testing.T, h http.Handler, data []byte, form bool, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader = bytes.NewReader(data)
	ct := "application/zip"
	if form {
		var buffer bytes.Buffer
		w := multipart.NewWriter(&buffer)
		p, err := w.CreateFormFile("file", "backup.zip")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		ct, body = w.FormDataContentType(), &buffer
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/backup/restore", body)
	r.RemoteAddr = "127.0.0.1:45001"
	r.Header.Set("X-Requested-With", "vey-ui")
	r.Header.Set("Content-Type", ct)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, r)
	return res
}

func TestM8BackupRedactedAndRestoreFormats(t *testing.T) {
	a, st, _ := webFixture(t, true)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, call(t, h, "GET", "/api/backup", "", false, nil), 401)
	login := call(t, h, "POST", "/api/login", `{"username":"admin","password":"fixture-password"}`, true, nil)
	requireCode(t, login, 200)
	cookie := login.Result().Cookies()[0]
	download := call(t, h, "GET", "/api/backup", "", false, cookie)
	requireCode(t, download, 200)
	if download.Header().Get("Content-Disposition") != `attachment; filename="vey-backup.zip"` {
		t.Fatal("missing backup attachment header")
	}
	snapshot, ok, err := openSnapshot(download.Body.Bytes(), webSnapshotName)
	if !ok || err != nil {
		t.Fatal("expected a redacted web snapshot")
	}
	secrets := []string{secretUUID, token, key, st.UI.PasswordHash}
	for _, secret := range secrets {
		if bytes.Contains(snapshot, []byte(secret)) {
			t.Fatal("backup exposed a credential")
		}
	}
	requireCode(t, call(t, h, "POST", "/api/hosts", `{"domain":"printer.example","ip":"192.0.2.4"}`, true, cookie), 200)
	requireCode(t, uploadFixture(t, h, download.Body.Bytes(), false, cookie), 200)
	restored, err := state.Load(a.Txn.StatePath)
	if err != nil || len(restored.Client.Hosts) != 0 || restored.Client.Nodes[0].UUID != secretUUID ||
		restored.DDNS.Token != token || restored.Client.WireGuard.PrivateKey != key || restored.UI.PasswordHash != st.UI.PasswordHash {
		t.Fatalf("snapshot did not restore configuration and preserve credentials: %v", err)
	}
	// Complete CLI backups can also be restored, without downloading their credentials through the UI.
	restored.Client.Hosts = []state.HostEntry{{Domain: "backup.example", IP: "192.0.2.9"}}
	data, err := json.Marshal(restored)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := snapshotZIP("state.json", data)
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, uploadFixture(t, h, archive, true, cookie), 200)
	if res := call(t, h, "GET", "/api/hosts", "", false, cookie); !strings.Contains(res.Body.String(), "backup.example") {
		t.Fatal("multipart backup did not apply")
	}
	requireCode(t, uploadFixture(t, h, make([]byte, backupUploadLimit+1), false, cookie), 413)
	bad, err := snapshotZIP("../state.json", data)
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, uploadFixture(t, h, bad, false, cookie), 400)
}

func TestM8DemoEndpoints(t *testing.T) {
	h := NewDemoHandler()
	exerciseM8(t, h, []apiCase{
		{"GET", "wanip", "", 200, "192.0.2.24"}, {"GET", "kernel", "", 200, "trixie"},
		{"POST", "nodes/bandwidth", `{}`, 200, "93.21"},
		{"POST", "nodes/bandwidth", `{"tag":"tokyo"}`, 200, "126.84"},
		{"POST", "nodes/bandwidth", `{"tag":"frankfurt"}`, 200, "42.18"},
		{"POST", "nodes/bandwidth", `{"tag":"missing"}`, 400, ""},
		{"POST", "proxy", `{"action":"stop"}`, 200, ""}, {"POST", "proxy", `{"action":"restart"}`, 200, ""},
		{"POST", "reboot", `{"confirm":true}`, 200, ""},
		{"GET", "routing", "", 200, "google-gemini"},
		{"POST", "routing/groups", `{"tag":"test","nodes":["tokyo"]}`, 200, ""},
		{"POST", "routing/presets", `{"name":"ads","group":"test"}`, 200, ""},
		{"DELETE", "routing/groups", `{"tag":"test"}`, 400, ""},
		{"DELETE", "routing/presets", `{"name":"ads"}`, 200, ""},
		{"POST", "routing/lan", `{"name":"office","source":["192.168.10.10/32"],"group":"test"}`, 200, ""},
		{"DELETE", "routing/lan", `{"name":"office"}`, 200, ""},
		{"DELETE", "routing/groups", `{"tag":"test"}`, 200, ""},
		{"POST", "routing/rules", `{"source":["192.168.10.8"],"outbound":"direct"}`, 200, ""},
		{"POST", "hosts", `{"domain":"lab.example","ip":"192.0.2.7"}`, 200, ""},
		{"GET", "hosts", "", 200, "lab.example"},
		{"DELETE", "hosts", `{"domain":"lab.example"}`, 200, ""},
		{"GET", "wg", "", 200, "phone"},
		{"POST", "wg/peers", `{"name":"peer"}`, 200, ""},
		{"DELETE", "wg/peers", `{"name":"peer"}`, 200, ""},
		{"POST", "wg/toggle", `{"enabled":false}`, 200, ""},
		{"GET", "rproxy", "", 200, "home"},
		{"POST", "rproxy/mappings", `{"name":"test","extPort":8444,"targetHost":"127.0.0.1","targetPort":443}`, 200, ""},
		{"DELETE", "rproxy/mappings", `{"name":"test"}`, 200, ""},
		{"POST", "rproxy/disable", "", 200, ""},
		{"GET", "fwd", "", 200, "fwd1"},
		{"POST", "fwd/transport", `{"which":"fwd1","transport":"xhttp"}`, 200, ""},
		{"POST", "fwd/disable", `{"which":"fwd1"}`, 200, ""},
	})
	download := call(t, h, "GET", "/api/backup", "", false, nil)
	requireCode(t, download, 200)
	requireCode(t, call(t, h, "POST", "/api/hosts", `{"domain":"lab.example","ip":"192.0.2.7"}`, true, nil), 200)
	requireCode(t, uploadFixture(t, h, download.Body.Bytes(), true, nil), 200)
	res := call(t, h, "GET", "/api/hosts", "", false, nil)
	if strings.Contains(res.Body.String(), "lab.example") {
		t.Fatal("demo did not restore snapshot")
	}
}

func TestM8LiveNetworkProbes(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "192.0.2.11") }))
	defer direct.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 3; i++ {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			err = serveM8Probe(conn)
			conn.Close()
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	a, _, _ := webFixture(t, false)
	h, err := NewHandler(a, Options{
		WanIP:     speedtest.WanIPOptions{DirectURL: direct.URL, ProxyURL: "http://probe.example/ip", Socks: listener.Addr().String(), Timeout: 3 * time.Second},
		Bandwidth: speedtest.BandwidthOptions{URL: "http://probe.example/download", Socks: listener.Addr().String(), MaxBytes: 32, Timeout: 3 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	exerciseM8(t, h, []apiCase{{"GET", "wanip", "", 200, `"proxyIp":"203.0.113.94"`}, {"POST", "nodes/bandwidth", `{}`, 200, `"bytes":32`},
		{"POST", "nodes/bandwidth", `{"tag":"one"}`, 200, `"tag":"one"`},
		{"POST", "nodes/bandwidth", `{"tag":"missing"}`, 400, ""},
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func serveM8Probe(conn net.Conn) error {
	r := bufio.NewReader(conn)
	var hello [2]byte
	if _, err := io.ReadFull(r, hello[:]); err != nil {
		return err
	}
	if hello[0] != 5 {
		return errors.New("expected SOCKS5")
	}
	if _, err := io.CopyN(io.Discard, r, int64(hello[1])); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return err
	}
	var request [5]byte
	if _, err := io.ReadFull(r, request[:]); err != nil {
		return err
	}
	if request[3] != 3 {
		return errors.New("expected domain resolution at proxy")
	}
	if _, err := io.CopyN(io.Discard, r, int64(request[4])+2); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	req, err := http.ReadRequest(r)
	if err != nil {
		return err
	}
	body := "203.0.113.94"
	if req.URL.Path == "/download" {
		body = strings.Repeat("x", 128)
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"+body)
	return err
}

func TestPresetCatalogMetadataAndGroupUpdate(t *testing.T) {
	h := NewDemoHandler()
	res := call(t, h, "GET", "/api/routing", "", false, nil)
	requireCode(t, res, http.StatusOK)
	var policy routingView
	if err := json.Unmarshal(res.Body.Bytes(), &policy); err != nil || len(policy.PresetCatalog) != 17 {
		t.Fatalf("expected 17 catalog entries: %v", err)
	}
	seen := make(map[string]presetView)
	for _, p := range policy.PresetCatalog {
		if p.Label == "" || p.Category == "" || p.Hint == "" {
			t.Errorf("missing metadata for %s", p.Name)
		}
		seen[p.Name] = p
	}
	for _, name := range []string{"hdh", "tvb", "bahamut"} {
		if seen[name].Category != "streaming" {
			t.Errorf("missing streaming preset %s", name)
		}
	}
	steam := seen["steam"]
	if steam.Label != "Steam / 游戏加速" || steam.Category != "direct" ||
		strings.Join(steam.Domain, ",") != "domain:steamserver.net,geosite:steam@cn,geosite:category-games@cn" {
		t.Fatalf("wrong Steam metadata: %+v", steam)
	}
	payload := `{"tag":"ai","nodes":["singapore"],"strategy":"random"}`
	update := "/api/routing/groups"
	requireCode(t, call(t, h, "PUT", update, payload, false, nil), http.StatusForbidden)
	requireCode(t, call(t, h, "PUT", update, payload, true, nil), http.StatusOK)
	res = call(t, h, "GET", "/api/routing", "", false, nil)
	requireCode(t, res, http.StatusOK)
	if err := json.Unmarshal(res.Body.Bytes(), &policy); err != nil {
		t.Fatal(err)
	}
	for _, group := range policy.Groups {
		if group.Tag == "ai" && group.Strategy == "random" && strings.Join(group.Nodes, ",") == "singapore" {
			requireCode(t, call(t, h, "DELETE", update, `{"tag":"ai"}`, true, nil), http.StatusBadRequest)
			return
		}
	}
	t.Fatal("updating an existing group did not retain its tag and change its nodes")
}

func TestNodeMutationsAndWriteOnlyUUID(t *testing.T) {
	const newUUID = "8617a5e7-eed2-4001-9869-730303a1581c"
	for _, demo := range []bool{false, true} {
		caseName, initial := "live", "one"
		if demo {
			caseName, initial = "demo", "tokyo"
		}
		t.Run(caseName, func(t *testing.T) {
			var h http.Handler
			var a *app.App
			if demo {
				h = NewDemoHandler()
			} else {
				a, _, _ = webFixture(t, false)
				var err error
				h, err = NewHandler(a, Options{})
				if err != nil {
					t.Fatal(err)
				}
			}
			const nodes = "/api/nodes"
			const rename = "/api/nodes/rename"
			add := `{"tag":"new","host":"2001:db8::44","uuid":"` + newUUID + `","primary":true}`
			edit := `{"oldTag":"new","newTag":"renamed"}`
			deleteReq := `{"tag":"renamed"}`
			for _, request := range []struct{ method, path, body string }{
				{"POST", nodes, add}, {"POST", rename, edit}, {"DELETE", nodes, deleteReq},
			} {
				requireCode(t, call(t, h, request.method, request.path, request.body, false, nil), http.StatusForbidden)
			}
			requireCode(t, call(t, h, "POST", nodes, `{"tag":"invalid","host":"node.example","port":65536,"uuid":"`+newUUID+`"}`, true, nil), http.StatusBadRequest)
			requireCode(t, call(t, h, "POST", nodes, add, true, nil), http.StatusOK)
			list := func() []app.NodeSummary {
				t.Helper()
				res := call(t, h, "GET", nodes, "", false, nil)
				requireCode(t, res, http.StatusOK)
				if strings.Contains(res.Body.String(), newUUID) || strings.Contains(res.Body.String(), secretUUID) ||
					strings.Contains(strings.ToLower(res.Body.String()), `"uuid"`) {
					t.Fatal("node list exposed write-only credentials")
				}
				var got []app.NodeSummary
				if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				return got
			}
			got := list()
			added := got[len(got)-1]
			if added.Tag != "new" || added.Host != "2001:db8::44" || !added.Primary || added.Port != 443 ||
				added.Protocol != "vless" || added.Transport != "xhttp" || added.Path != "/xhttp" || !added.TLS || !added.DoH {
				t.Fatal("incorrect default node summary")
			}
			if a != nil {
				st, err := state.Load(a.Txn.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				saved := st.Client.Nodes[len(st.Client.Nodes)-1]
				if saved.Path != "/xhttp" || !saved.TLS || saved.UUID != newUUID {
					t.Fatal("node defaults or credentials were not persisted")
				}
			}
			requireCode(t, call(t, h, "POST", rename, edit, true, nil), http.StatusOK)
			got = list()
			if got[len(got)-1].Tag != "renamed" || !got[len(got)-1].Primary {
				t.Fatal("rename lost primary node")
			}
			requireCode(t, call(t, h, "DELETE", nodes, deleteReq, true, nil), http.StatusOK)
			got = list()
			if got[0].Tag != initial || !got[0].Primary || got[len(got)-1].Tag == "renamed" {
				t.Fatal("primary deletion did not elect first remaining node")
			}
			if !demo {
				requireCode(t, call(t, h, "DELETE", nodes, `{"tag":"two"}`, true, nil), http.StatusOK)
				requireCode(t, call(t, h, "DELETE", nodes, `{"tag":"one"}`, true, nil), http.StatusOK)
				if len(list()) != 0 {
					t.Fatal("only remaining node was not deleted")
				}
			}
		})
	}
}

func TestPasswordChangeKeepsOnlyCurrentSession(t *testing.T) {
	a, initial, _ := webFixture(t, true)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	const oldLogin = `{"username":"admin","password":"fixture-password"}`
	login := func() *http.Cookie {
		response := call(t, h, "POST", "/api/login", oldLogin, true, nil)
		requireCode(t, response, http.StatusOK)
		return response.Result().Cookies()[0]
	}
	current, other := login(), login()
	const path = "/api/ui/passwd"
	const change = `{"currentPassword":"fixture-password","newPassword":"new-fixture-password"}`
	requireCode(t, call(t, h, "POST", path, change, true, nil), http.StatusUnauthorized)
	requireCode(t, call(t, h, "POST", path, change, false, current), http.StatusForbidden)
	requireCode(t, call(t, h, "POST", path, `{"currentPassword":"wrong","newPassword":"new-fixture-password"}`, true, current), http.StatusForbidden)
	requireCode(t, call(t, h, "POST", path, `{"currentPassword":"fixture-password","newPassword":"short"}`, true, current), http.StatusBadRequest)
	response := call(t, h, "POST", path, change, true, current)
	requireCode(t, response, http.StatusOK)
	saved, err := state.Load(a.Txn.StatePath)
	if err != nil || !VerifyPassword("new-fixture-password", saved.UI.PasswordHash) {
		t.Fatal("new password was not saved")
	}
	for _, secret := range []string{"fixture-password", "new-fixture-password", initial.UI.PasswordHash, saved.UI.PasswordHash} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatal("password change response exposed a secret")
		}
	}
	requireCode(t, call(t, h, "GET", "/api/status", "", false, current), http.StatusOK)
	requireCode(t, call(t, h, "GET", "/api/status", "", false, other), http.StatusUnauthorized)
	requireCode(t, call(t, h, "POST", "/api/login", oldLogin, true, nil), http.StatusUnauthorized)
	requireCode(t, call(t, h, "POST", "/api/login", `{"username":"admin","password":"new-fixture-password"}`, true, nil), http.StatusOK)
}

func TestCertificateImportZIP(t *testing.T) {
	a, _, _ := webFixture(t, true)
	h, err := NewHandler(a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	login := call(t, h, "POST", "/api/login", `{"username":"admin","password":"fixture-password"}`, true, nil)
	requireCode(t, login, http.StatusOK)
	cookie := login.Result().Cookies()[0]

	chain, key, err := cert.GenerateSelfSigned(nil, []string{"import.example"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	chainFile, keyFile, zipFile := filepath.Join(dir, "chain.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.zip")
	if err := os.WriteFile(chainFile, chain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := cert.ExportZip(chainFile, keyFile, zipFile); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(zipFile)
	if err != nil {
		t.Fatal(err)
	}
	upload := func(handler http.Handler, payload []byte, csrf bool, session *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/cert/import", bytes.NewReader(payload))
		r.RemoteAddr = "127.0.0.1:64119"
		r.Header.Set("Content-Type", "application/zip")
		r.ContentLength = -1
		if csrf {
			r.Header.Set("X-Requested-With", "vey-ui")
		}
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	requireCode(t, upload(h, data, true, nil), http.StatusUnauthorized)
	requireCode(t, upload(h, data, false, cookie), http.StatusForbidden)
	requireCode(t, upload(h, make([]byte, (2<<20)+1), true, cookie), http.StatusRequestEntityTooLarge)
	requireCode(t, upload(h, []byte("invalid ZIP"), true, cookie), http.StatusConflict)
	requireCode(t, upload(h, data, true, cookie), http.StatusOK)
	demo := NewDemoHandler()
	requireCode(t, upload(demo, data, true, nil), http.StatusOK)
	demoView := call(t, demo, "GET", "/api/cert", "", false, nil)
	requireCode(t, demoView, http.StatusOK)
	if !strings.Contains(demoView.Body.String(), `"selfSigned":true`) {
		t.Fatal("demo certificate status did not update")
	}

	view := call(t, h, "GET", "/api/cert", "", false, cookie)
	requireCode(t, view, http.StatusOK)
	var info cert.Info
	if err := json.Unmarshal(view.Body.Bytes(), &info); err != nil || !info.SelfSigned ||
		!strings.Contains(info.Subject, "import.example") || strings.Contains(view.Body.String(), "PRIVATE KEY") {
		t.Fatal("certificate response did not contain only public metadata")
	}
}
