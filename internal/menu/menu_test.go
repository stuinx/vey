package menu

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuinx/vey/internal/app"
	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/render"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

func menuApp(t *testing.T, role string) *app.App {
	t.Helper()
	dir := t.TempDir()
	st := &state.State{SchemaVersion: 2, Role: role}
	switch role {
	case "server":
		st.Server = &state.ServerConfig{Domain: "server.example", Port: 443, Path: "/xhttp",
			Users: []state.User{{ID: "tester", UUID: "01234567-89ab-4cde-8123-456789abcdef"}}}
	case "landing":
		st.Landing = &state.LandingConfig{Domain: "landing.example", Path: "/x"}
	case "relay":
		st.Relay = &state.RelayConfig{Engine: "xray"}
	default:
		st.Client = &state.ClientConfig{LanInterface: "eth0", LanCIDR: "192.0.2.1/24"}
	}
	path := filepath.Join(dir, "state.json")
	if err := state.Save(path, st); err != nil {
		t.Fatal(err)
	}
	return &app.App{Version: "m3-test", Opts: app.Options{SkipBootstrap: true}, Txn: txn.Manager{StatePath: path}}
}

func setupApp(t *testing.T) *app.App {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &app.App{Version: "setup-test", Opts: render.Options{SkipBootstrap: true,
		EtcDir: dir + "/etc", SystemdDir: dir + "/systemd", SysctlDir: dir + "/sysctl",
		NginxConfPath: dir + "/nginx.conf", NginxSiteDir: dir + "/www", UnboundConfPath: dir + "/unbound.conf",
		UnboundDefaultPath: dir + "/unbound",
	}, Txn: txn.Manager{StatePath: dir + "/etc/state.json", StatePrevPath: dir + "/etc/state.prev.json",
		TxnDir: dir + "/etc/.txn", LockPath: dir + "/etc/.txn/lock"}}
}

func TestReinstallConfirmation(t *testing.T) {
	a := setupApp(t)
	dir := filepath.Dir(a.Opts.EtcDir)
	a.Opts.RunDir = filepath.Join(dir, "run")
	a.Opts.NFTPath = filepath.Join(dir, "missing-nft")
	ctx := context.Background()
	if err := a.InstallRelay(ctx, app.InstallRelayRequest{Config: state.RelayConfig{Engine: "xray"}}); err != nil {
		t.Fatal(err)
	}
	ssl := filepath.Join(a.Opts.EtcDir, "ssl", "fullchain.pem")
	if err := state.WriteAtomic(ssl, []byte("preserve"), 0644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := InstallRole(ctx, a, strings.NewReader("\n"), &out, true, "relay"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "检测到已安装 (relay)，是否先卸载再重装？") ||
		strings.Contains(out.String(), "转发引擎") {
		t.Fatal("declining reinstall did not return from the prompt")
	}
	st, err := state.Load(a.Txn.StatePath)
	if err != nil || st.Relay.Engine != "xray" {
		t.Fatal("declining reinstall changed deployment")
	}
	out.Reset()
	if err := InstallRole(ctx, a, strings.NewReader("y\ny\nnft\n\n\n"), &out, true, "relay"); err != nil {
		t.Fatal(err)
	}
	st, err = state.Load(a.Txn.StatePath)
	if err != nil || st.Relay.Engine != "nft" || !strings.Contains(out.String(), "保留 /etc/vey/ssl") {
		t.Fatal("confirmed reinstall did not initialize the new configuration")
	}
	if content, err := os.ReadFile(ssl); err != nil || string(content) != "preserve" {
		t.Fatal("reinstall did not preserve SSL files")
	}
}

func TestSetupMenuAndDashboardTransition(t *testing.T) {
	a := setupApp(t)
	ctx := context.Background()
	var out bytes.Buffer
	if err := Run(ctx, a, strings.NewReader("exit\n"), &out, true); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"VEY SETUP", "setup-test", "OS/Kernel/Arch", "状态：未初始化",
		"1) 安装 Server", "2) 安装 Client", "3) 安装 Landing", "4) 安装 Relay", "5) 内核管理", "0) 更新 vey", "q) 退出"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("setup menu missing %q", want)
		}
	}
	out.Reset()
	if err := Run(ctx, a, strings.NewReader("4\n\n\n\nq\n"), &out, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "VEY RELAY") || !strings.Contains(out.String(), "Relay 已安装") {
		t.Fatal("setup did not return to the installed dashboard")
	}
}

func TestInstallRoleWizards(t *testing.T) {
	const uuid = "01234567-89ab-4cde-8123-456789abcdef"
	const password = "fixture-ui-password"
	chain, key, err := cert.GenerateSelfSigned(nil, []string{"node.example"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	chainPath, keyPath, archive := dir+"/fullchain.pem", dir+"/privkey.pem", dir+"/cert.zip"
	if err := os.WriteFile(chainPath, chain, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := cert.ExportZip(chainPath, keyPath, archive); err != nil {
		t.Fatal(err)
	}
	pemInput := "1\n" + chainPath + "\n" + keyPath + "\n"
	warpKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, test := range []struct {
		name, role, input string
	}{
		{"server PEM", "server", "node.example\n\n\n\n\n" + pemInput},
		{"server ZIP", "server", "node.example\n8443\n/tunnel\nn\ny\n2\n" + archive + "\n"},
		{"client", "client", "\n\n\n\n\n\nnode.example:8443\n" + uuid + "\n\n\n\n\n" + password + "\nn\n"},
		{"landing", "landing", "node.example\n\n\n8443\n" + pemInput + "y\nwarp.example:2408\n" + warpKey + "\n" + warpKey + "\n192.0.2.2/32\n\n"},
		{"relay", "relay", "xray\ny\ny\n\nnone\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := setupApp(t)
			in, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			defer writer.Close()
			if _, err := writer.WriteString(test.input); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := InstallRole(context.Background(), a, in, &out, true, test.role); err != nil {
				t.Fatalf("wizard failed: %v\n%s", err, out.String())
			}
			for _, secret := range []string{uuid, password, "PRIVATE KEY", warpKey} {
				if strings.Contains(out.String(), secret) {
					t.Fatal("wizard printed a secret")
				}
			}
			st, err := state.Load(a.Txn.StatePath)
			if err != nil || st.Role != test.role {
				t.Fatalf("unexpected persisted role: %v", err)
			}
			switch test.role {
			case "server":
				if len(st.Server.Users) != 1 || st.Server.Users[0].ID != "default" ||
					st.Server.Cert.CertFile != a.Opts.EtcDir+"/ssl/fullchain.pem" {
					t.Fatal("server wizard did not persist its default user or managed certificate")
				}
				if test.name == "server PEM" && !strings.Contains(out.String(), "https://node.example:443/dq") {
					t.Fatal("missing default DoH URL")
				}
				if test.name == "server ZIP" && (!st.IPv6 || st.Server.Port != 8443 || st.Server.Path != "/tunnel" ||
					st.DNS == nil || st.DNS.Mode != "none" || !strings.Contains(out.String(), "DoH：停用")) {
					t.Fatal("server wizard did not honor custom settings")
				}
				out.Reset()
				if err := Run(context.Background(), a, strings.NewReader("7\nq\n"), &out, true); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.String(), "节点信息") || !strings.Contains(out.String(), "用户数：1") ||
					strings.Contains(out.String(), st.Server.Users[0].UUID) {
					t.Fatal("missing or unredacted node info")
				}
			case "client":
				if len(st.Client.ChinaDNS) != 2 || st.Client.ChinaDNS[0] != "223.5.5.5" || st.Client.LanInterface == "" ||
					st.Client.LanCIDR == "" || len(st.Client.Nodes) != 1 || st.Client.PrimaryTag != "main" ||
					st.Client.Nodes[0].Port != 8443 || st.Client.Nodes[0].Path != "/xhttp" || st.Client.Nodes[0].UUID != uuid {
					t.Fatal("client wizard did not persist its LAN defaults and node")
				}
				if st.UI == nil || !st.UI.Enabled || !st.UI.TLS || st.UI.Listen != "0.0.0.0" || st.UI.Port != 8080 ||
					st.UI.AuthUser != "admin" || !strings.HasPrefix(st.UI.PasswordHash, "sha256$") ||
					!strings.Contains(out.String(), "Web UI：https://") {
					t.Fatal("client wizard did not configure authenticated HTTPS")
				}
				if _, err := cert.Inspect(a.Opts.EtcDir+"/ssl/fullchain.pem", a.Opts.EtcDir+"/ssl/privkey.pem"); err != nil {
					t.Fatal("missing self-signed Web UI certificate")
				}
			case "landing":
				if len(st.Landing.Users) != 1 || st.Landing.Users[0].ID != "default" || st.Landing.TCPPort != 8443 ||
					st.Landing.Warp == nil || !st.Landing.Warp.Enabled {
					t.Fatal("landing wizard did not persist default user, TCP/TLS and WARP settings")
				}
			case "relay":
				if st.Relay.Engine != "xray" || !st.IPv6 || st.Relay.RproxyS == nil ||
					!st.Relay.RproxyS.Enabled || st.Relay.RproxyS.ListenPort != 24443 {
					t.Fatal("relay wizard did not persist engine, IPv6 and RproxyS settings")
				}
			}
		})
	}
}

func TestDashboardAllRolesAndWideAlignment(t *testing.T) {
	t.Setenv("VEY_FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "")
	for _, role := range []string{"server", "client", "landing", "relay"} {
		t.Run(role, func(t *testing.T) {
			var out bytes.Buffer
			if err := Run(context.Background(), menuApp(t, role), strings.NewReader("Q\n"), &out, false); err != nil {
				t.Fatal(err)
			}
			text := out.String()
			if !strings.Contains(text, "============ VEY "+strings.ToUpper(role)+" ============") ||
				!strings.Contains(text, "OS/Kernel/Arch") || !strings.Contains(text, "SSL 到期") ||
				strings.Contains(text, "\x1b") || strings.Contains(text, "01234567") {
				t.Fatalf("unexpected dashboard appearance")
			}
			if role == "client" && !strings.Contains(text, "geosite-lite.dat") {
				t.Fatal("missing rules status")
			}
		})
	}
	if a, b := pad("防火墙", 10), pad("foobar", 10); a != "防火墙    " || b != "foobar    " {
		t.Fatalf("misaligned fullwidth labels: %q %q", a, b)
	}
	if got := pad("e\u0301", 2); got != "e\u0301 " {
		t.Fatalf("combining mark consumed a column: %q", got)
	}
}

func TestMenuForcedColorAndPipe(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("VEY_FORCE_COLOR", "1")
	var out bytes.Buffer
	if err := Run(context.Background(), menuApp(t, "server"), strings.NewReader("3\n1\nq\nQ\n"), &out, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\x1b[") || strings.Contains(out.String(), "\x1b[2J") ||
		!strings.Contains(out.String(), "tester") || strings.Contains(out.String(), "01234567") {
		t.Fatal("incorrect forced color, cleanup, or redaction")
	}

	t.Setenv("VEY_FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "1")
	pipeIn, pipeOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeIn.Close()
	defer pipeOut.Close()
	done := make(chan error, 1)
	a := menuApp(t, "client")
	var piped bytes.Buffer
	go func() { done <- Run(context.Background(), a, pipeIn, &piped, false) }()
	if _, err := pipeOut.WriteString("3\n1\n0\nq\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(piped.String(), "\x1b") || !strings.Contains(piped.String(), "列出节点") {
			t.Fatal("piped menu did not execute list and exit")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("piped menu blocked waiting for extra input")
	}
}
