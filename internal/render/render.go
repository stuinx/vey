package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

type Options struct {
	RelayNFTAvailable *bool
	EtcDir            string
	RunDir            string
	RulesDir          string
	NginxConfPath     string
	NginxSiteDir      string
	SystemdDir        string
	OpenRCDir         string
	InitSystem        string
	SysctlDir         string
	UnboundConfPath   string
	StatePath         string
	VeyPath           string
	XrayPath          string
	MosdnsPath        string
	NFTPath           string
	IPPath            string
	TCPath            string
	WGQuickPath       string
	LANAddress        string
	LanIP             string
	WithoutGeoAssets  bool
	SysctlPath        string
	DNSLogPath        string

	UnboundDefaultPath string
	SkipBootstrap      bool
}

func DefaultOptions() Options {
	opts, _ := (Options{}).defaults()
	return opts
}

var (
	safePath  = regexp.MustCompile(`^/[A-Za-z0-9_/+.@-]+$`)
	safeRoute = regexp.MustCompile(`^/[A-Za-z0-9_/+.~-]*$`)
	safeTag   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

func (o Options) defaults() (Options, error) {
	switch o.InitSystem {
	case "", "systemd", "openrc":
	default:
		return Options{}, errors.New("render init system must be systemd or openrc")
	}
	if o.EtcDir == "" {
		o.EtcDir = "/etc/vey"
	}
	if o.InitSystem == "openrc" && o.NginxConfPath == "" {
		o.NginxConfPath = "/etc/nginx/http.d/nginx-vey.conf"
	}
	for _, entry := range []struct {
		ptr  *string
		path string
	}{
		{&o.RunDir, "/run/vey"}, {&o.RulesDir, o.EtcDir + "/rules"},
		{&o.NginxConfPath, "/etc/nginx/conf.d/nginx-vey.conf"}, {&o.NginxSiteDir, "/var/www/vey"},
		{&o.SystemdDir, "/etc/systemd/system"}, {&o.OpenRCDir, "/etc/init.d"}, {&o.SysctlDir, "/etc/sysctl.d"},
		{&o.UnboundConfPath, "/etc/unbound/unbound.conf.d/unbound-vey.conf"},
		{&o.UnboundDefaultPath, "/etc/default/unbound"},
		{&o.DNSLogPath, o.EtcDir + "/mosdns.log"}, {&o.StatePath, o.EtcDir + "/state.json"}, {&o.VeyPath, "/usr/local/bin/vey"},
		{&o.XrayPath, "/usr/local/bin/xray"}, {&o.MosdnsPath, "/usr/local/bin/mosdns"},
		{&o.NFTPath, "/usr/sbin/nft"}, {&o.IPPath, "/usr/sbin/ip"}, {&o.TCPath, "/usr/sbin/tc"},
		{&o.WGQuickPath, "/usr/bin/wg-quick"}, {&o.EtcDir, "/etc/vey"},
		{&o.SysctlPath, "/usr/sbin/sysctl"},
	} {
		if *entry.ptr == "" {
			*entry.ptr = entry.path
		}
		if !validPath(*entry.ptr) {
			return Options{}, errors.New("render options must use clean absolute paths with safe configuration characters")
		}
	}
	return o, nil
}

func validPath(path string) bool {
	return safePath.MatchString(path) && filepath.Clean(path) == path
}

func file(path, content string) txn.Target {
	return txn.Target{Path: path, Content: []byte(content), Mode: 0644}
}

func secret(path, content string) txn.Target {
	return txn.Target{Path: path, Content: []byte(content), Mode: 0600}
}

type object map[string]any

func xrayFile(path string, config object) (txn.Target, error) {
	content, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return txn.Target{}, errors.New("cannot encode Xray configuration")
	}
	return txn.Target{Path: path, Content: append(content, '\n'), Mode: 0600}, nil
}

func vlessUsers(users []state.User) []object {
	clients := make([]object, 0, len(users))
	for _, user := range users {
		clients = append(clients, object{"id": user.UUID})
	}
	return clients
}

func listenAddress(ipv6 bool) string {
	if ipv6 {
		return "::"
	}
	return "0.0.0.0"
}

func network(protocol string) string {
	if protocol == "" {
		return "tcp"
	}
	return protocol
}

func endpoint(addr string, defaultPort int) (string, error) {
	if parsed, err := netip.ParseAddr(addr); err == nil && parsed.Zone() == "" {
		return net.JoinHostPort(addr, strconv.Itoa(defaultPort)), nil
	}
	if parsed, err := netip.ParseAddrPort(addr); err == nil && parsed.Addr().Zone() == "" && parsed.Port() > 0 {
		return parsed.String(), nil
	}
	// The state schema already validates DNS hostnames.
	if host, port, err := net.SplitHostPort(addr); err == nil && safePath.MatchString("/"+host) {
		if value, err := strconv.Atoi(port); err == nil && value >= 1 && value <= 65535 {
			return net.JoinHostPort(host, strconv.Itoa(value)), nil
		}
	}
	if !strings.ContainsAny(addr, ":/?@[]") && addr != "" && safePath.MatchString("/"+addr) {
		return net.JoinHostPort(addr, strconv.Itoa(defaultPort)), nil
	}
	return "", errors.New("DNS bridge upstream must be a DNS host or IP endpoint")
}

const bbr = "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n"

func (o Options) isOpenRC() bool {
	return o.InitSystem == "openrc"
}

func (o Options) openrcService(name, command, args, depend, startPre string, quiet bool) txn.Target {
	return o.openrcEnvService(name, "", command, args, depend, startPre, quiet)
}

func (o Options) openrcEnvService(name, env, command, args, depend, startPre string, quiet bool) txn.Target {
	var b strings.Builder
	b.WriteString("#!/sbin/openrc-run\n\n")
	if env != "" {
		b.WriteString(env)
		if !strings.HasSuffix(env, "\n") {
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "name=\"vey-%s\"\n", name)
	fmt.Fprintf(&b, "command=\"%s\"\n", command)
	fmt.Fprintf(&b, "command_args=\"%s\"\n", args)
	b.WriteString("command_background=\"yes\"\n")
	b.WriteString("pidfile=\"/run/${RC_SVCNAME}.pid\"\n")
	if quiet {
		b.WriteString("output_log=\"/dev/null\"\nerror_log=\"/dev/null\"\n")
	}
	if startPre != "" {
		b.WriteString("\nstart_pre() {\n    ")
		b.WriteString(startPre)
		b.WriteString("\n}\n")
	}
	b.WriteString("\ndepend() {\n    need net\n")
	if depend != "" {
		for _, line := range strings.Split(strings.TrimSuffix(depend, "\n"), "\n") {
			if strings.HasPrefix(line, "    ") {
				b.WriteString(line)
			} else {
				b.WriteString("    " + line)
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("}\n")
	return txn.Target{Path: o.OpenRCDir + "/vey-" + name, Content: []byte(b.String()), Mode: 0755}
}

func (o Options) openrcOneshot(name, depend, startBody, stopBody string) txn.Target {
	var b strings.Builder
	b.WriteString("#!/sbin/openrc-run\n\n")
	fmt.Fprintf(&b, "name=\"vey-%s\"\n", name)
	b.WriteString("\ndepend() {\n    need net\n")
	if depend != "" {
		for _, line := range strings.Split(strings.TrimSuffix(depend, "\n"), "\n") {
			if strings.HasPrefix(line, "    ") {
				b.WriteString(line)
			} else {
				b.WriteString("    " + line)
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("}\n\nstart() {\n    ")
	b.WriteString(startBody)
	b.WriteString("\n}\n\nstop() {\n    ")
	b.WriteString(stopBody)
	b.WriteString("\n}\n")
	return txn.Target{Path: o.OpenRCDir + "/vey-" + name, Content: []byte(b.String()), Mode: 0755}
}

func (o Options) service(name, dependencies, body string) txn.Target {
	content := "[Unit]\nDescription=vey " + name + "\nAfter=network-online.target\nWants=network-online.target\n" +
		dependencies + "\n[Service]\n" + body + "\n[Install]\nWantedBy=multi-user.target\n"
	return file(o.SystemdDir+"/vey-"+name+".service", content)
}

func (o Options) timer(name, schedule string) txn.Target {
	return file(o.SystemdDir+"/vey-"+name+".timer",
		"[Unit]\nDescription=vey "+name+" schedule\n\n[Timer]\n"+schedule+
			"Unit=vey-"+name+".service\n\n[Install]\nWantedBy=timers.target\n")
}

func (o Options) scheduled(st *state.State) ([]txn.Target, error) {
	var targets []txn.Target
	if cfg := st.Proxy; cfg != nil && cfg.Enabled {
		chain, key, err := certificatePaths(o.EtcDir, cfg.Cert)
		if err != nil {
			return nil, err
		}
		listen6 := ""
		if st.IPv6 {
			listen6 = fmt.Sprintf("    listen [::]:%d ssl;\n", cfg.ListenPort)
		}
		var b strings.Builder
		if len(cfg.Routes) == 0 {
			fmt.Fprintf(&b, `server {
    listen %d ssl;
%s    http2 on;
    server_name _;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    return 404;
}
`, cfg.ListenPort, listen6, chain, key)
		} else {
			for _, r := range cfg.Routes {
				if strings.ContainsAny(r.Domain, " \t\r\n;{}") || strings.ContainsAny(r.Upstream, " \t\r\n;{}") {
					return nil, errors.New("reverse proxy domain and upstream contain unsafe characters")
				}
				sslVerify := ""
				if r.Insecure {
					sslVerify = "        proxy_ssl_verify off;\n"
				}
				fmt.Fprintf(&b, `server {
    listen %d ssl;
%s    http2 on;
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 0;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_max_temp_file_size 0;

    location / {
        proxy_pass %s;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
        proxy_set_header Range $http_range;
        proxy_set_header If-Range $http_if_range;
        proxy_redirect off;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
%s    }
}
`, cfg.ListenPort, listen6, r.Domain, chain, key, r.Upstream, sslVerify)
			}
		}
		confPath := filepath.Join(filepath.Dir(o.NginxConfPath), "nginx-vey-proxy.conf")
		targets = append(targets, file(confPath, b.String()))
	}
	if cfg := st.UI; cfg != nil && cfg.Enabled {
		logArgs := ""
		if st.Role == "client" {
			logArgs = " --dns-log " + o.DNSLogPath
		}
		if o.isOpenRC() {
			targets = append(targets, o.openrcService("ui", o.VeyPath,
				"ui serve --listen "+cfg.Address()+" --state "+o.StatePath+logArgs, "", "", false))
		} else {
			targets = append(targets, o.service("ui", "",
				"ExecStart="+o.VeyPath+" ui serve --listen "+cfg.Address()+" --state "+o.StatePath+logArgs+
					"\nRestart=on-failure\nUMask=0077\n"))
		}
	}
	if o.isOpenRC() {
		return targets, nil
	}
	if cfg := st.DDNS; cfg != nil && cfg.Enabled {
		interval := cfg.IntervalMin
		if interval == 0 {
			interval = 5
		}
		if interval < 1 || interval > 1440 {
			return nil, errors.New("ddns.intervalMin must be between 1 and 1440")
		}
		targets = append(targets,
			o.service("ddns", "", "Type=oneshot\nExecStart="+o.VeyPath+" ddns run --state "+o.StatePath+"\n"),
			o.timer("ddns", fmt.Sprintf("OnBootSec=1min\nOnUnitActiveSec=%dmin\n", interval)))
	}
	if HasCertificateRenewal(st) {
		targets = append(targets, o.service("cert-renew", "",
			"Type=oneshot\nTimeoutStartSec=12min\nExecStart="+o.VeyPath+" cert renew --state "+o.StatePath+"\n"),
			o.timer("cert-renew", "OnCalendar=daily\nPersistent=true\n"))
	}
	if cfg := st.AutoUpdate; cfg != nil && cfg.Enabled {
		if st.Role != "client" || cfg.BinaryCron != "" {
			calendar, err := timerSchedule(cfg.BinaryCron)
			if err != nil {
				return nil, fmt.Errorf("autoUpdate.binaryCron: %w", err)
			}
			targets = append(targets,
				o.service("self-update", "", "Type=oneshot\nExecStart="+o.VeyPath+" update --target "+o.VeyPath+"\n"),
				o.timer("self-update", "OnCalendar="+calendar+"\nPersistent=true\n"))
		}
		if st.Role == "client" {
			calendar, err := timerSchedule(cfg.RulesCron)
			if err != nil {
				return nil, fmt.Errorf("autoUpdate.rulesCron: %w", err)
			}
			command := o.VeyPath + " rules update --state " + o.StatePath + " --rules-dir " + o.RulesDir
			targets = append(targets,
				o.service("rules-update", "", "Type=oneshot\nExecStart="+command+"\n"),
				o.timer("rules-update", "OnCalendar="+calendar+"\nPersistent=true\n"))
		}
	}
	return targets, nil
}

// HasCertificateRenewal matches the certificate selected by the management commands.
func HasCertificateRenewal(st *state.State) bool {
	if st == nil {
		return false
	}
	cfg := st.ActiveCertificate()
	return cfg != nil && cfg.CertFile != "" && cfg.KeyFile != "" && (cfg.TokenFile != "" || cfg.Token != "")
}

func timerSchedule(value string) (string, error) {
	if value == "" || value == "@daily" {
		return "daily", nil
	}
	parts := strings.Fields(value)
	if len(parts) != 5 || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("expected a five-field cron expression")
	}
	// systemd calendar lists and repetitions cover minute/hour/date cron schedules.
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, part := range parts {
		var err error
		parts[i], err = calendarField(part, limits[i][0], limits[i][1])
		if err != nil {
			return "", err
		}
	}
	day := ""
	if parts[4] != "*" {
		if parts[2] != "*" {
			return "", errors.New("schedule must use either day-of-month or day-of-week")
		}
		var weekdays []string
		for _, item := range strings.Split(parts[4], ",") {
			value, err := strconv.Atoi(item)
			if err != nil {
				return "", errors.New("schedule weekdays must be numeric values")
			}
			weekdays = append(weekdays, []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}[value%7])
		}
		day = strings.Join(weekdays, ",") + " "
	}
	return day + "*-" + parts[3] + "-" + parts[2] + " " + parts[1] + ":" + parts[0] + ":00", nil
}

func calendarField(value string, low, high int) (string, error) {
	if value == "*" {
		return value, nil
	}
	items := strings.Split(value, ",")
	for i, item := range items {
		base, step, stepped := strings.Cut(item, "/")
		if stepped {
			n, err := strconv.Atoi(step)
			if err != nil || n <= 0 || n > high-low+1 || strconv.Itoa(n) != step {
				return "", errors.New("invalid step in schedule")
			}
		}
		start, end, ranged := strings.Cut(base, "-")
		if stepped && base == "*" {
			start, end, ranged = strconv.Itoa(low), strconv.Itoa(high), true
		}
		a, err := strconv.Atoi(start)
		if err != nil || a < low || a > high || !numeric.MatchString(start) {
			return "", errors.New("invalid value in schedule")
		}
		items[i] = strconv.Itoa(a)
		if ranged {
			b, err := strconv.Atoi(end)
			if err != nil || b < a || b > high || !numeric.MatchString(end) {
				return "", errors.New("invalid range in schedule")
			}
			items[i] += ".." + strconv.Itoa(b)
		}
		if stepped {
			items[i] += "/" + step
		}
	}
	return strings.Join(items, ","), nil
}

var numeric = regexp.MustCompile(`^[0-9]+$`)

const xrayQuiet = "StandardOutput=null\nStandardError=null\n"
