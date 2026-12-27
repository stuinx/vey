package menu

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stuinx/vey/internal/acme"
	"github.com/stuinx/vey/internal/app"
	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/kernel"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/updater"
	"github.com/stuinx/vey/internal/webui"
)

// InstallRole runs the same role wizard as the setup menu.
func InstallRole(ctx context.Context, a *app.App, in io.Reader, out io.Writer, isTTY bool, role string) error {
	err := newSession(ctx, a, in, out, isTTY).installRole(role)
	if errors.Is(err, io.EOF) || errors.Is(err, errBack) {
		return errors.New("安装向导已取消")
	}
	return err
}

func (s *session) setupMenu() error {
	info := (kernel.Options{}).Status(s.ctx)
	distro := info.Distro
	if distro == "" {
		distro = runtime.GOOS
	}
	fmt.Fprintln(s.out, "============ VEY SETUP ============")
	fmt.Fprintf(s.out, "版本 %s   OS/Kernel/Arch %s / %s / %s\n", s.app.Version, distro, info.Kernel, info.Arch)
	fmt.Fprintln(s.out, `状态：未初始化
1) 安装 Server（服务端 + 自建递归 DoH）
2) 安装 Client（透明旁路网关 + Web UI）
3) 安装 Landing（纯净落地节点）
4) 安装 Relay（中转 / RproxyS）
5) 内核管理（Zabbly / XanMod）
0) 更新 vey
q) 退出`)
	choice, err := s.readLine("请选择", false)
	if err != nil {
		return err
	}
	switch strings.ToLower(choice) {
	case "q", "exit":
		return errBack
	case "0":
		err = s.updateBinary()
	case "5":
		err = s.submenu("内核管理",
			item{"查看内核状态", func() error {
				return output(s, func(ctx context.Context) (kernel.Info, error) {
					return (kernel.Options{}).Status(ctx), nil
				})
			}},
			item{"安装 Zabbly", func() error { return s.installKernel("zabbly") }},
			item{"安装 XanMod", func() error { return s.installKernel("xanmod") }})
	default:
		if role, ok := map[string]string{"1": "server", "2": "client", "3": "landing", "4": "relay"}[choice]; ok {
			err = s.installRole(role)
		} else {
			fmt.Fprintln(s.out, "无效选项")
		}
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if errors.Is(err, io.EOF) {
		return err
	}
	s.showError(err)
	return nil
}

func (s *session) installKernel(kind string) error {
	ok, err := s.confirm("确认安装 "+kind+" 内核？", false)
	if err != nil || !ok {
		return err
	}
	if err := kernel.Install(s.ctx, kind, "", nil); err != nil {
		return err
	}
	fmt.Fprintln(s.out, "内核已安装，重启后运行 uname -r 确认版本")
	return nil
}

func (s *session) installRole(role string) error {
	switch role {
	case "server", "client", "landing", "relay":
	default:
		return errors.New("请选择 server、client、landing 或 relay")
	}
	report, err := s.app.Status(s.ctx)
	if err == nil {
		yes, err := s.confirm(fmt.Sprintf("检测到已安装 (%s)，是否先卸载再重装？", report.Role), false)
		if err != nil || !yes {
			return err
		}
		if err := s.uninstallDeployment(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	switch role {
	case "server", "landing":
		return s.installEndpoint(role)
	case "client":
		return s.installClient()
	}
	return s.installRelay()
}

// ConfirmUninstall reads the interactive CLI confirmation.
func ConfirmUninstall(ctx context.Context, in io.Reader, out io.Writer) (bool, error) {
	return newSession(ctx, nil, in, out, true).confirm("确认卸载 vey？", false)
}

func (s *session) uninstallDeployment() error {
	keep, err := s.confirm("保留 /etc/vey/ssl 中的证书和凭据？", true)
	if err != nil {
		return err
	}
	if err := s.app.Uninstall(s.ctx, keep); err != nil {
		return err
	}
	fmt.Fprintln(s.out, "vey 部署已卸载")
	return nil
}

func (s *session) value(label, fallback string) (string, error) {
	if fallback != "" {
		label += " [" + fallback + "]"
	}
	for {
		value, err := s.readLine(label, false)
		if err != nil {
			return "", err
		}
		if value != "" {
			return value, nil
		}
		if fallback != "" {
			return fallback, nil
		}
		fmt.Fprintln(s.out, "此项必填")
	}
}

func (s *session) confirm(label string, yes bool) (bool, error) {
	suffix := " [y/N]"
	if yes {
		suffix = " [Y/n]"
	}
	for {
		answer, err := s.readLine(label+suffix, false)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(answer) {
		case "":
			return yes, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			fmt.Fprintln(s.out, "请输入 y 或 n")
		}
	}
}

func (s *session) port(label string, fallback int) (int, error) {
	for {
		value, err := s.value(label, strconv.Itoa(fallback))
		if err != nil {
			return 0, err
		}
		port, err := strconv.Atoi(value)
		if err == nil && port >= 0 && port <= 65535 && (port > 0 || fallback == 0) {
			return port, nil
		}
		fmt.Fprintln(s.out, "请输入有效端口")
	}
}

func (s *session) certificate(domain string) (state.CertConfig, func(), error) {
	var cfg state.CertConfig
	fmt.Fprintln(s.out, `证书方式
1) 已有证书 PEM 文件
2) 导入证书 ZIP 包
3) Cloudflare DNS-01 自动申请`)
	for {
		choice, err := s.readLine("请选择证书方式", false)
		if err != nil {
			return cfg, nil, err
		}
		switch strings.ToLower(choice) {
		case "q", "exit":
			return cfg, nil, errBack
		case "1":
			cfg.CertFile, err = s.value("证书 PEM 路径", "")
			if err == nil {
				cfg.KeyFile, err = s.value("私钥 PEM 路径", "")
			}
			return cfg, nil, err
		case "2":
			archive, err := s.value("证书 ZIP 路径", "")
			if err != nil {
				return cfg, nil, err
			}
			dir, err := os.MkdirTemp("", "vey-install-cert-")
			if err != nil {
				return cfg, nil, errors.New("无法创建证书临时目录")
			}
			cleanup := func() { _ = os.RemoveAll(dir) }
			cfg.CertFile, cfg.KeyFile, err = cert.ExtractZip(archive, dir)
			return cfg, cleanup, err
		case "3":
			token, err := s.readLine("Cloudflare API Token", true)
			if err != nil {
				return cfg, nil, err
			}
			if strings.TrimSpace(token) == "" {
				return cfg, nil, errors.New("需要 Cloudflare API Token")
			}
			email, err := s.readLine("ACME 联系邮箱（可选）", false)
			if err != nil {
				return cfg, nil, err
			}
			result, err := s.app.CertIssue(s.ctx, acme.IssueRequest{Domain: domain, CFToken: token, Email: email})
			if err != nil {
				return cfg, nil, errors.New("Cloudflare DNS-01 证书签发失败")
			}
			cfg.CertFile, cfg.KeyFile = result.CertPath, result.KeyPath
			cfg.TokenFile = filepath.Join(filepath.Dir(result.KeyPath), "cf-token")
			cfg.ACMEDomain, cfg.ACMEEmail = domain, email
			return cfg, nil, nil
		default:
			fmt.Fprintln(s.out, "无效选项")
		}
	}
}

func (s *session) installEndpoint(role string) error {
	domain, err := s.value("域名", "")
	if err != nil {
		return err
	}
	port, err := s.port("监听端口", 443)
	if err != nil {
		return err
	}
	path, err := s.value("XHTTP 路径", "/xhttp")
	if err != nil {
		return err
	}

	if role == "server" {
		doh, err := s.confirm("启用自建递归 DoH？", true)
		if err != nil {
			return err
		}
		ipv6, err := s.confirm("启用 IPv6？", false)
		if err != nil {
			return err
		}
		cfg, cleanup, err := s.certificate(domain)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil {
			return err
		}
		req := app.InstallServerRequest{IPv6: ipv6, Config: state.ServerConfig{Domain: domain, Port: port, Path: path, Cert: cfg}}
		if !doh {
			req.DNS = &state.DNSConfig{Mode: "none"}
		}
		if err := s.app.InstallServer(s.ctx, req); err != nil {
			return err
		}
		users, err := s.app.UserList(s.ctx)
		if err != nil {
			return err
		}
		if len(users) == 0 {
			if err := s.app.UserAdd(s.ctx, "default", ""); err != nil {
				return fmt.Errorf("Server 已安装，创建默认用户失败：%w", err)
			}
		}
	} else {
		if err := s.installLanding(domain, port, path); err != nil {
			return err
		}
	}

	report, err := s.app.Status(s.ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(s.out, "安装完成")
	printNodeInfo(s.out, report)
	fmt.Fprintln(s.out, "查看用户：vey user list   分享默认节点：vey user share default")
	return nil
}

func (s *session) installLanding(domain string, port int, path string) error {
	tcpPort, err := s.port("TCP/TLS 直连端口（0 停用）", 0)
	if err != nil {
		return err
	}
	cfg, cleanup, err := s.certificate(domain)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return err
	}
	warp, err := s.confirm("启用 WARP？", false)
	if err != nil {
		return err
	}
	req := app.InstallLandingRequest{User: "default", Config: state.LandingConfig{
		Domain: domain, ListenPort: port, Path: path, TCPPort: tcpPort, Cert: cfg,
	}}
	if warp {
		fields, err := s.form("WARP 对端 host:port", "*WARP 私钥", "WARP 对端公钥", "WARP 地址 CIDR（逗号分隔）")
		if err != nil {
			return err
		}
		req.Config.Warp = &state.WarpConfig{Enabled: true, Endpoint: fields[0], PrivateKey: fields[1],
			PublicKey: fields[2], Address: itemsCSV(fields[3])}
	}
	req.IPv6, err = s.confirm("启用 IPv6？", false)
	if err != nil {
		return err
	}
	return s.app.InstallLanding(s.ctx, req)
}

func printNodeInfo(out io.Writer, report *app.StatusReport) {
	fmt.Fprintln(out, "节点信息")
	if server := report.Server; server != nil {
		fmt.Fprintf(out, "域名：%s   端口：%d   路径：%s   用户数：%d\n", server.Domain, server.Port, server.Path, server.Users)
		if server.DoHPath != "" {
			fmt.Fprintf(out, "DoH 路径：%s   DoH URL：https://%s%s\n",
				server.DoHPath, net.JoinHostPort(server.Domain, strconv.Itoa(server.Port)), server.DoHPath)
		} else {
			fmt.Fprintln(out, "DoH：停用")
		}
	} else if landing := report.Landing; landing != nil {
		fmt.Fprintf(out, "域名：%s   端口：%d   路径：%s   用户数：%d\n", landing.Domain, landing.ListenPort, landing.Path, landing.Users)
		fmt.Fprintln(out, "DoH：停用")
	}
}

func discoverLAN(want string, subnet netip.Prefix) (string, netip.Prefix) {
	var preferred netip.Addr
	if want == "" {
		// UDP connect selects a local route without sending a packet.
		if socket, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}); err == nil {
			preferred, _ = netip.AddrFromSlice(socket.LocalAddr().(*net.UDPAddr).IP)
			_ = socket.Close()
		}
	}
	ifaces, _ := net.Interfaces()
	var name string
	var first netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || (want != "" && iface.Name != want) {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() ||
				(subnet.IsValid() && !subnet.Contains(prefix.Addr())) {
				continue
			}
			if prefix.Addr() == preferred.Unmap() {
				return iface.Name, prefix
			}
			if !first.IsValid() {
				name, first = iface.Name, prefix
			}
		}
	}
	return name, first
}

func (s *session) installClient() error {
	iface, detected := discoverLAN("", netip.Prefix{})
	cidr := "10.0.0.0/24"
	if detected.IsValid() {
		cidr = detected.String()
	} else {
		iface = "eth0"
	}
	selectedIface, err := s.value("LAN 接口", iface)
	if err != nil {
		return err
	}
	if selectedIface != iface {
		iface, cidr = selectedIface, "10.0.0.0/24"
		if _, selected := discoverLAN(iface, netip.Prefix{}); selected.IsValid() {
			cidr = selected.String()
		}
	}
	cidr, err = s.value("LAN IPv4 CIDR", cidr)
	if err != nil {
		return err
	}
	dns, err := s.value("中国 DNS（逗号分隔）", "223.5.5.5,119.29.29.29")
	if err != nil {
		return err
	}
	ipv6, err := s.confirm("启用 IPv6？", false)
	if err != nil {
		return err
	}
	cfg := state.ClientConfig{LanInterface: iface, LanCIDR: cidr, ChinaDNS: itemsCSV(dns)}
	if err := s.app.InstallClient(s.ctx, app.InstallClientRequest{Config: cfg, IPv6: ipv6}); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "Client 已安装   LAN：%s %s\n", iface, cidr)

	add, err := s.confirm("是否立即添加首个节点？", true)
	if err != nil {
		return err
	}
	if add {
		if err := s.addFirstNode(); err != nil {
			return fmt.Errorf("首个节点配置失败：%w", err)
		}
	}
	enableUI, err := s.confirm("是否立即启用 HTTPS Web UI？", true)
	if err != nil {
		return err
	}
	if enableUI {
		port, err := s.enableClientUI()
		if err != nil {
			return fmt.Errorf("Web UI 启用失败：%w", err)
		}
		subnet, _ := netip.ParsePrefix(cidr)
		_, address := discoverLAN(iface, subnet)
		host := "<LAN-IP>"
		if address.IsValid() {
			host = address.Addr().String()
		} else if subnet.IsValid() && (subnet.Bits() == 32 || subnet.Addr() != subnet.Masked().Addr()) {
			host = subnet.Addr().String()
		}
		fmt.Fprintf(s.out, "Web UI：https://%s/\n", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	update, err := s.confirm("是否立即拉取并编译分流规则？", true)
	if err != nil {
		return err
	}
	if update {
		if _, err := s.app.RulesUpdate(s.ctx, updater.RulesOptions{BaseURL: os.Getenv("VEY_RULES_BASE_URL")}, false); err != nil {
			return fmt.Errorf("规则更新失败：%w", err)
		}
	}
	return nil
}

func (s *session) addFirstNode() error {
	tag, err := s.value("节点标签", "main")
	if err != nil {
		return err
	}
	host, err := s.value("节点 host:port", "")
	if err != nil {
		return err
	}
	port := 443
	if name, rawPort, err := net.SplitHostPort(host); err == nil {
		port, err = strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("节点端口必须在 1–65535")
		}
		host = name
	} else if ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); err == nil {
		host = ip.String()
	}
	uuid, err := s.readLine("节点 UUID", true)
	if err != nil {
		return err
	}
	path, err := s.value("节点 XHTTP 路径", "/xhttp")
	if err != nil {
		return err
	}
	return s.app.NodeAdd(s.ctx, state.NodeConfig{Tag: tag, Domain: host, Port: port, UUID: strings.TrimSpace(uuid),
		Path: path, Protocol: "vless", Transport: "xhttp", TLS: true, HasDoH: true}, true)
}

func (s *session) enableClientUI() (int, error) {
	port, err := s.port("Web UI 端口", 8080)
	if err != nil {
		return 0, err
	}
	user, err := s.value("Web UI 用户名", "admin")
	if err != nil {
		return 0, err
	}
	var password string
	for {
		password, err = s.readLine("Web UI 密码（至少 8 个字符）", true)
		if err != nil {
			return 0, err
		}
		if utf8.RuneCountInString(password) >= 8 && len(password) <= 4096 {
			break
		}
		fmt.Fprintln(s.out, "密码至少 8 个字符，最多 4096 字节")
	}
	hash, err := webui.HashPassword(password)
	if err != nil {
		return 0, err
	}
	return port, s.app.UISet(s.ctx, func(cfg *state.UIConfig) {
		*cfg = state.UIConfig{Enabled: true, Listen: "0.0.0.0", Port: port, AuthUser: user, PasswordHash: hash, TLS: true}
	})
}

func (s *session) installRelay() error {
	engine, err := s.value("转发引擎 auto / nft / xray", "auto")
	if err != nil {
		return err
	}
	ipv6, err := s.confirm("启用 IPv6？", false)
	if err != nil {
		return err
	}
	enable, err := s.confirm("启用 RproxyS？", false)
	if err != nil {
		return err
	}
	var rproxy app.RproxyServerEnableRequest
	if enable {
		rproxy.ListenPort, err = s.port("RproxyS 监听端口", 24443)
		if err != nil {
			return err
		}
		rproxy.Security, err = s.value("RproxyS 传输安全 tls / none", "tls")
		if err != nil {
			return err
		}
		switch rproxy.Security {
		case "tls":
			fields, err := s.form("RproxyS TLS 域名", "证书 PEM 路径", "私钥 PEM 路径")
			if err != nil {
				return err
			}
			rproxy.Domain = fields[0]
			rproxy.Certificate = app.CertImportRequest{CertPath: fields[1], KeyPath: fields[2]}
		case "none":
		default:
			return errors.New("RproxyS 传输安全必须是 tls 或 none")
		}
	}
	req := app.InstallRelayRequest{IPv6: ipv6, Config: state.RelayConfig{Engine: engine}}
	if enable {
		req.Config.RproxyS = &state.RproxyServerConfig{Enabled: true, Domain: rproxy.Domain, ListenPort: rproxy.ListenPort, Security: rproxy.Security}
		req.Certificate = rproxy.Certificate
	}
	if err := s.app.InstallRelay(s.ctx, req); err != nil {
		return err
	}
	fmt.Fprintf(s.out, "Relay 已安装   转发引擎：%s\n", engine)
	if enable {
		fmt.Fprintf(s.out, "RproxyS 已启用   端口：%d   传输安全：%s\n", rproxy.ListenPort, rproxy.Security)
	}
	return nil
}
