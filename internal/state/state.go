package state

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type State struct {
	SchemaVersion int               `json:"schemaVersion"`
	Role          string            `json:"role"`
	IPv6          bool              `json:"ipv6"`
	Server        *ServerConfig     `json:"server,omitempty"`
	Client        *ClientConfig     `json:"client,omitempty"`
	Landing       *LandingConfig    `json:"landing,omitempty"`
	Relay         *RelayConfig      `json:"relay,omitempty"`
	DNS           *DNSConfig        `json:"dns,omitempty"`
	DDNS          *DDNSConfig       `json:"ddns,omitempty"`
	AutoUpdate    *AutoUpdateConfig `json:"autoUpdate,omitempty"`
	UI            *UIConfig           `json:"ui,omitempty"`
	Proxy         *ReverseProxyConfig `json:"proxy,omitempty"`
}

type ReverseProxyConfig struct {
	Enabled    bool               `json:"enabled"`
	ListenPort int                `json:"listenPort,omitempty"`
	Cert       CertConfig         `json:"cert,omitempty"`
	Routes     []ReverseProxyRule `json:"routes,omitempty"`
}

type ReverseProxyRule struct {
	Name     string `json:"name"`
	Domain   string `json:"domain"`
	Upstream string `json:"upstream"`
	Insecure bool   `json:"insecure,omitempty"`
}

type ServerConfig struct {
	Domain        string              `json:"domain,omitempty"`
	Port          int                 `json:"port,omitempty"`
	Path          string              `json:"path,omitempty"`
	Users         []User              `json:"users,omitempty"`
	Cert          CertConfig          `json:"cert,omitempty"`
	ForwardEngine string              `json:"forwardEngine,omitempty"`
	Forwards      []ForwardRule       `json:"forwards,omitempty"`
	RproxyS       *RproxyServerConfig `json:"rproxyS,omitempty"`
	Warp          *WarpConfig         `json:"warp,omitempty"`
	PublicPort    int                 `json:"publicPort,omitempty"`
	ConnectHost   string              `json:"connectHost,omitempty"`
	ConnectPort   int                 `json:"connectPort,omitempty"`
}

type LandingConfig struct {
	Domain      string      `json:"domain"`
	ListenPort  int         `json:"listenPort,omitempty"`
	PublicPort  int         `json:"publicPort,omitempty"`
	TCPPort     int         `json:"tcpPort,omitempty"`
	ConnectHost string      `json:"connectHost,omitempty"`
	ConnectPort int         `json:"connectPort,omitempty"`
	Path        string      `json:"path"`
	Users       []User      `json:"users,omitempty"`
	Cert        CertConfig  `json:"cert,omitempty"`
	Warp        *WarpConfig `json:"warp,omitempty"`
}

func (l LandingConfig) EffectiveListenPort() int {
	if l.ListenPort == 0 {
		return 443
	}
	return l.ListenPort
}

type RelayConfig struct {
	Engine   string              `json:"engine,omitempty"`
	Forwards []ForwardRule       `json:"forwards,omitempty"`
	RproxyS  *RproxyServerConfig `json:"rproxyS,omitempty"`
}

type RproxyServerConfig struct {
	Enabled    bool                  `json:"enabled"`
	Domain     string                `json:"domain,omitempty"`
	ListenPort int                   `json:"listenPort,omitempty"`
	PublicPort int                   `json:"publicPort,omitempty"`
	UUID       string                `json:"uuid,omitempty"`
	Security   string                `json:"security,omitempty"`
	Cert       CertConfig            `json:"cert,omitempty"`
	Mappings   []RproxyServerMapping `json:"mappings,omitempty"`
}

func (r RproxyServerConfig) EffectiveSecurity() string {
	if r.Security == "" {
		return "tls"
	}
	return r.Security
}

type RproxyServerMapping struct {
	Name    string `json:"name"`
	Tag     string `json:"tag,omitempty"`
	ExtPort int    `json:"extPort"`
	Proto   string `json:"proto,omitempty"`
}

type User struct {
	ID   string `json:"id"`
	UUID string `json:"uuid"`
}

type CertConfig struct {
	CertFile    string `json:"certFile,omitempty"`
	KeyFile     string `json:"keyFile,omitempty"`
	TokenFile   string `json:"tokenFile,omitempty"`
	Token       string `json:"token,omitempty"`
	ACMEDomain  string `json:"acmeDomain,omitempty"`
	ACMEEmail   string `json:"acmeEmail,omitempty"`
	ACMEStaging bool   `json:"acmeStaging,omitempty"`
}

type ForwardRule struct {
	Name       string `json:"name"`
	ListenPort int    `json:"listenPort"`
	PublicPort int    `json:"publicPort,omitempty"`
	TargetHost string `json:"targetHost"`
	TargetPort int    `json:"targetPort"`
	Proto      string `json:"proto,omitempty"`
}

type WarpConfig struct {
	Enabled    bool     `json:"enabled"`
	PrivateKey string   `json:"privateKey,omitempty"`
	PublicKey  string   `json:"publicKey,omitempty"`
	Address    []string `json:"address,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
	Reserved   []int    `json:"reserved,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
}

type ClientConfig struct {
	Hosts        []HostEntry      `json:"hosts,omitempty"`
	LanInterface string           `json:"lanInterface"`
	LanCIDR      string           `json:"lanCidr"`
	ChinaDNS     []string         `json:"chinaDns,omitempty"`
	FallbackDoH  string           `json:"fallbackDoh,omitempty"`
	PrimaryTag   string           `json:"primaryTag,omitempty"`
	Nodes        []NodeConfig     `json:"nodes,omitempty"`
	Routing      *RoutingConfig   `json:"routing,omitempty"`
	Adblock      *AdblockConfig   `json:"adblock,omitempty"`
	WireGuard    *WireGuardConfig `json:"wireguard,omitempty"`
	RproxyC      *RproxyConfig    `json:"rproxyC,omitempty"`
	Fwd0         *FwdConfig       `json:"fwd0,omitempty"`
	Fwd1         *FwdConfig       `json:"fwd1,omitempty"`
	Perf         *PerfConfig         `json:"perf,omitempty"`
	Forwards     []ForwardRule       `json:"forwards,omitempty"`
	RproxyS      *RproxyServerConfig `json:"rproxyS,omitempty"`
}

type NodeConfig struct {
	Tag       string `json:"tag"`
	Domain    string `json:"domain"`
	Port      int    `json:"port"`
	UUID      string `json:"uuid"`
	Path      string `json:"path"`
	Protocol  string `json:"protocol,omitempty"`
	Transport string `json:"transport,omitempty"`
	WSHost    string `json:"wsHost,omitempty"`
	AlterID   int    `json:"alterId,omitempty"`
	TLS       bool   `json:"tls,omitempty"`
	SNI       string `json:"sni,omitempty"`
	HasDoH    bool   `json:"hasDoH,omitempty"`
	DoHPath   string `json:"dohPath,omitempty"`
}

type HostEntry struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
}

type RoutingConfig struct {
	Groups  []PolicyGroup `json:"groups,omitempty"`
	Rules   []RoutingRule `json:"rules,omitempty"`
	Presets []PresetRule  `json:"presets,omitempty"`
	Lan     []LanRule     `json:"lan,omitempty"`
}

type PolicyGroup struct {
	Tag      string   `json:"tag"`
	Strategy string   `json:"strategy,omitempty"`
	Nodes    []string `json:"nodes,omitempty"`
}

type PresetRule struct {
	Name     string `json:"name"`
	Outbound string `json:"outbound,omitempty"`
	Group    string `json:"group,omitempty"`
}

type LanRule struct {
	Name     string   `json:"name"`
	Source   []string `json:"source"`
	Outbound string   `json:"outbound,omitempty"`
	Group    string   `json:"group,omitempty"`
}

type RoutingRule struct {
	Source   []string `json:"source,omitempty"`
	Domain   []string `json:"domain,omitempty"`
	IP       []string `json:"ip,omitempty"`
	Outbound string   `json:"outbound,omitempty"`
	Group    string   `json:"group,omitempty"`
}

type DNSConfig struct {
	Mode      string   `json:"mode,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
	DoHPath   string   `json:"dohPath,omitempty"`
	Listen    string   `json:"listen,omitempty"`
	LogSize   int      `json:"logSize,omitempty"`
}

type AdblockConfig struct {
	Enabled bool     `json:"enabled"`
	Allow   []string `json:"allow,omitempty"`
	Block   []string `json:"block,omitempty"`
}

type WireGuardConfig struct {
	Enabled        bool     `json:"enabled"`
	Interface      string   `json:"interface,omitempty"`
	EndpointHost   string   `json:"endpointHost,omitempty"`
	ListenPort     int      `json:"listenPort,omitempty"`
	PublicPort     int      `json:"publicPort,omitempty"`
	SubnetCIDR     string   `json:"subnetCidr,omitempty"`
	MTU            int      `json:"mtu,omitempty"`
	PrivateKey     string   `json:"privateKey,omitempty"`
	PrivateKeyFile string   `json:"privateKeyFile,omitempty"`
	PublicKey      string   `json:"publicKey,omitempty"`
	Peers          []WGPeer `json:"peers,omitempty"`
}

type WGPeer struct {
	Name           string   `json:"name"`
	Address        string   `json:"address,omitempty"`
	AllowedIPs     []string `json:"allowedIps,omitempty"`
	PublicKey      string   `json:"publicKey,omitempty"`
	PrivateKey     string   `json:"privateKey,omitempty"`
	PrivateKeyFile string   `json:"privateKeyFile,omitempty"`
	PresharedKey   string   `json:"presharedKey,omitempty"`
}

type RproxyConfig struct {
	Enabled    bool            `json:"enabled"`
	ServerHost string          `json:"serverHost,omitempty"`
	ServerPort int             `json:"serverPort,omitempty"`
	UUID       string          `json:"uuid,omitempty"`
	Security   string          `json:"security,omitempty"`
	SNI        string          `json:"sni,omitempty"`
	Mappings   []RproxyMapping `json:"mappings,omitempty"`
}

type RproxyMapping struct {
	Name       string `json:"name"`
	Tag        string `json:"tag"`
	ExtPort    int    `json:"extPort"`
	Proto      string `json:"proto,omitempty"`
	TargetHost string `json:"targetHost"`
	TargetPort int    `json:"targetPort"`
}

type FwdConfig struct {
	Transport  string     `json:"transport,omitempty"`
	Enabled    bool       `json:"enabled"`
	Domain     string     `json:"domain,omitempty"`
	PublicHost string     `json:"publicHost,omitempty"`
	PublicPort int        `json:"publicPort,omitempty"`
	ListenPort int        `json:"listenPort,omitempty"`
	Path       string     `json:"path,omitempty"`
	Users      []User     `json:"users,omitempty"`
	Cert       CertConfig `json:"cert,omitempty"`
}

type PerfConfig struct {
	CNDirect      bool   `json:"cnDirect"`
	Flowtable     bool   `json:"flowtable"`
	CAKE          bool   `json:"cake"`
	CAKEBandwidth string `json:"cakeBandwidth,omitempty"`
}

type DDNSConfig struct {
	Enabled     bool   `json:"enabled"`
	Provider    string `json:"provider,omitempty"`
	Domain      string `json:"domain,omitempty"`
	TokenFile   string `json:"tokenFile,omitempty"`
	Token       string `json:"token,omitempty"`
	IPv4        bool   `json:"ipv4,omitempty"`
	IPv6        bool   `json:"ipv6,omitempty"`
	Proxied     bool   `json:"proxied,omitempty"`
	IntervalMin int    `json:"intervalMin,omitempty"`
}

type AutoUpdateConfig struct {
	Enabled    bool   `json:"enabled"`
	RulesCron  string `json:"rulesCron,omitempty"`
	BinaryCron string `json:"binaryCron,omitempty"`
}

type UIConfig struct {
	Enabled      bool   `json:"enabled"`
	Listen       string `json:"listen,omitempty"`
	Port         int    `json:"port,omitempty"`
	AuthUser     string `json:"authUser,omitempty"`
	PasswordHash string `json:"passwordHash,omitempty"`
	TLS          bool   `json:"tls,omitempty"`
}

func (u *UIConfig) Address() string {
	host, port := "127.0.0.1", 8080
	if u != nil {
		if u.Listen != "" {
			host = u.Listen
		}
		if u.Port != 0 {
			port = u.Port
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func Load(path string) (*State, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var st State
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&st); err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return nil, errors.New("decode state: unknown field")
		}
		var syntax *json.SyntaxError
		var kind *json.UnmarshalTypeError
		switch {
		case errors.As(err, &syntax):
			return nil, fmt.Errorf("decode state: invalid JSON near byte %d", syntax.Offset)
		case errors.As(err, &kind):
			return nil, fmt.Errorf("decode state: invalid type near byte %d", kind.Offset)
		default:
			return nil, errors.New("decode state: cannot read JSON object")
		}
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("state must contain exactly one JSON object")
	}
	// Earlier Schema v2 files represented these roles with a server section.
	if old := st.Server; old != nil && st.Client == nil && st.Landing == nil && st.Relay == nil {
		switch st.Role {
		case "landing":
			st.Landing = &LandingConfig{Domain: old.Domain, ListenPort: old.Port, Path: old.Path,
				PublicPort: old.PublicPort, ConnectHost: old.ConnectHost, ConnectPort: old.ConnectPort,
				Users: old.Users, Cert: old.Cert, Warp: old.Warp}
			st.Server = nil
		case "relay":
			st.Relay = &RelayConfig{Engine: old.ForwardEngine, Forwards: old.Forwards}
			st.Server = nil
		}
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return &st, nil
}

func Save(path string, st *State) error {
	if err := st.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, append(data, '\n'), 0600)
}

// WriteAtomic replaces a file and syncs both its contents and directory entry.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	if path == "" || strings.HasSuffix(path, "/") {
		return errors.New("file path must name a file")
	}
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		path = cwd + "/" + path
	}
	if err := checkPath("file", path, false); err != nil {
		return err
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := mkdirDurable(dir); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".vey-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return SyncDir(dir)
}

func mkdirDurable(dir string) error {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if err := mkdirDurable(parent); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
	}
	return SyncDir(parent)
}

func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

var (
	uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	tagPattern  = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	domainLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

func validDomain(value string) bool {
	value = strings.TrimSuffix(value, ".")
	if len(value) > 253 || !strings.ContainsAny(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if !domainLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func validIP(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Zone() == ""
}

func validHost(value string) bool {
	return validIP(value) || validDomain(value)
}

func validEndpoint(value string) bool {
	if validIP(value) {
		return true
	}
	addr, err := netip.ParseAddrPort(value)
	return err == nil && addr.Addr().Zone() == "" && addr.Port() != 0
}

func validDNSUpstream(value string) bool {
	if validEndpoint(value) || validHost(value) || validHTTPS(value) {
		return true
	}
	host, port, err := net.SplitHostPort(value)
	n, portErr := strconv.Atoi(port)
	return err == nil && portErr == nil && validDomain(host) && validPort(n)
}

func validPort(port int) bool {
	return port >= 1 && port <= 65535
}

func optionalPort(port int) bool {
	return port == 0 || validPort(port)
}

func checkPath(field, path string, route bool) error {
	if route {
		decoded, err := url.PathUnescape(path)
		if err != nil || strings.Contains(decoded, "%") {
			return fmt.Errorf("%s must be an absolute path without traversal", field)
		}
		path = decoded
	}
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\\\x00\r\n\t") ||
		(route && strings.ContainsAny(path, "?# ")) {
		return fmt.Errorf("%s must be an absolute path without traversal", field)
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return fmt.Errorf("%s must be an absolute path without traversal", field)
		}
	}
	return nil
}

func validateCert(field string, cert CertConfig) error {
	for _, entry := range []struct{ suffix, path string }{
		{".certFile", cert.CertFile}, {".keyFile", cert.KeyFile}, {".tokenFile", cert.TokenFile},
	} {
		if entry.path != "" {
			if err := checkPath(field+entry.suffix, entry.path, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateUsers(field string, users []User) error {
	ids := make(map[string]bool)
	uuids := make(map[string]bool)
	for i, user := range users {
		location := fmt.Sprintf("%s[%d]", field, i)
		uuid := strings.ToLower(user.UUID)
		if !uuidPattern.MatchString(uuid) {
			return fmt.Errorf("%s.uuid must be a standard UUID", location)
		}
		if strings.TrimSpace(user.ID) == "" || ids[user.ID] || uuids[uuid] {
			return fmt.Errorf("%s must have a nonempty ID and unique ID and UUID", location)
		}
		ids[user.ID], uuids[uuid] = true, true
	}
	return nil
}

type listeners map[int]string

func (ports listeners) add(field string, port int) error {
	if !validPort(port) {
		return fmt.Errorf("%s must be in 1–65535", field)
	}
	if other := ports[port]; other != "" {
		return fmt.Errorf("%s conflicts with %s on port %d", field, other, port)
	}
	ports[port] = field
	return nil
}

func (st *State) Validate() error {
	if st == nil || st.SchemaVersion != 2 {
		return errors.New("schemaVersion must be 2")
	}
	ports := make(listeners)
	if (st.Server != nil && st.Role != "server") || (st.Client != nil && st.Role != "client") ||
		(st.Landing != nil && st.Role != "landing") || (st.Relay != nil && st.Role != "relay") {
		return errors.New("configuration section must match the selected role")
	}
	switch st.Role {
	case "server":
		if st.Server == nil {
			return errors.New("role requires server configuration")
		}
		if err := st.Server.validate(st.Role, ports); err != nil {
			return err
		}
	case "landing":
		if st.Landing == nil {
			return errors.New("landing role requires landing configuration")
		}
		if err := st.Landing.validate(ports); err != nil {
			return err
		}
	case "relay":
		if st.Relay == nil {
			return errors.New("relay role requires relay configuration")
		}
		if err := st.Relay.validate(ports); err != nil {
			return err
		}
	case "client":
		if st.Client == nil || st.Server != nil {
			return errors.New("client role requires client configuration")
		}
		ports[12345], ports[10808] = "client transparent proxy", "client SOCKS"
		if len(st.Client.Nodes) > 0 {
			ports[10809] = "client SOCKS probe"
		}
		if err := st.Client.validate(ports); err != nil {
			return err
		}
	default:
		return errors.New("role must be server, client, landing, or relay")
	}

	if st.DNS != nil {
		dns := st.DNS
		if dns.Mode != "" && dns.Mode != "unbound" && dns.Mode != "upstream" && dns.Mode != "none" {
			return errors.New("dns.mode must be unbound, upstream, or none")
		}
		if dns.DoHPath != "" {
			if err := checkPath("dns.dohPath", dns.DoHPath, true); err != nil {
				return err
			}
		}
		for _, upstream := range dns.Upstreams {
			if !validDNSUpstream(upstream) {
				return errors.New("dns.upstreams contains an invalid endpoint")
			}
		}
		if dns.Listen != "" {
			if !validEndpoint(dns.Listen) {
				return errors.New("dns.listen must be an IP address or IP:port")
			}
			port := 53
			if address, err := netip.ParseAddrPort(dns.Listen); err == nil {
				port = int(address.Port())
			}
			if err := ports.add("dns.listen", port); err != nil {
				return err
			}
		}
	}
	if st.Role == "client" && (st.DNS == nil || st.DNS.Listen == "") {
		if err := ports.add("client DNS", 53); err != nil {
			return err
		}
	}
	if cfg := st.DDNS; cfg != nil {
		if (cfg.Enabled || cfg.Domain != "") && !validDomain(cfg.Domain) {
			return errors.New("ddns.domain must be a valid domain")
		}
		if cfg.TokenFile != "" {
			if err := checkPath("ddns.tokenFile", cfg.TokenFile, false); err != nil {
				return err
			}
		}
	}
	if p := st.Proxy; p != nil {
		if err := p.validate(ports); err != nil {
			return err
		}
	}
	if ui := st.UI; ui != nil {
		if ui.Listen != "" && !validIP(ui.Listen) {
			return errors.New("ui.listen must be an IP address")
		}
		if ui.Enabled {
			return ports.add("ui.port", ui.Port)
		}
		if !optionalPort(ui.Port) {
			return errors.New("ui.port must be in 1–65535")
		}
	}
	return nil
}

func (l *LandingConfig) validate(ports listeners) error {
	if !validDomain(l.Domain) || (l.ConnectHost != "" && !validHost(l.ConnectHost)) ||
		!optionalPort(l.PublicPort) || !optionalPort(l.ConnectPort) {
		return errors.New("landing has an invalid domain, connect host, or public/connect port")
	}
	if err := ports.add("landing.listenPort", l.EffectiveListenPort()); err != nil {
		return err
	}
	if l.TCPPort != 0 {
		if err := ports.add("landing.tcpPort", l.TCPPort); err != nil {
			return err
		}
	}
	if err := checkPath("landing.path", l.Path, true); err != nil {
		return err
	}
	if err := validateUsers("landing.users", l.Users); err != nil {
		return err
	}
	if (l.Cert.CertFile == "") != (l.Cert.KeyFile == "") {
		return errors.New("landing certificate and key paths must be provided together")
	}
	if err := validateCert("landing.cert", l.Cert); err != nil {
		return err
	}
	if w := l.Warp; w != nil {
		if err := validateCIDRs("landing.warp.address", w.Address); err != nil {
			return err
		}
		if w.Enabled {
			host, port, err := net.SplitHostPort(w.Endpoint)
			number, portErr := strconv.Atoi(port)
			if err != nil || portErr != nil || !validPort(number) || !validHost(host) {
				return errors.New("landing WARP requires a valid endpoint")
			}
			priv, privErr := base64.StdEncoding.Strict().DecodeString(w.PrivateKey)
			pub, pubErr := base64.StdEncoding.Strict().DecodeString(w.PublicKey)
			if privErr != nil || pubErr != nil || len(priv) != 32 || len(pub) != 32 ||
				len(w.Address) == 0 || (len(w.Reserved) != 0 && len(w.Reserved) != 3) || w.MTU < 0 {
				return errors.New("landing WARP requires valid keys, addresses, and options")
			}
			for _, n := range w.Reserved {
				if n < 0 || n > 255 {
					return errors.New("landing WARP reserved values must be bytes")
				}
			}
		}
	}
	return nil
}

func (r *RelayConfig) validate(ports listeners) error {
	if r.Engine != "" && r.Engine != "auto" && r.Engine != "nft" && r.Engine != "xray" {
		return errors.New("relay.engine must be auto, nft, or xray")
	}
	forwardNames := make(map[string]bool)
	for i, f := range r.Forwards {
		field := fmt.Sprintf("relay.forwards[%d]", i)
		if strings.TrimSpace(f.Name) == "" || forwardNames[f.Name] || !validHost(f.TargetHost) ||
			!validPort(f.TargetPort) || !optionalPort(f.PublicPort) || !validProtocol(f.Proto) {
			return fmt.Errorf("%s requires a unique name and valid target, ports, and protocol", field)
		}
		forwardNames[f.Name] = true
		if err := ports.add(field+".listenPort", f.ListenPort); err != nil {
			return err
		}
	}
	return validateRproxyS("relay.rproxyS", r.RproxyS, ports)
}

func validateRproxyS(prefix string, s *RproxyServerConfig, ports listeners) error {
	if s == nil {
		return nil
	}
	if s.Security != "" && s.Security != "tls" && s.Security != "none" {
		return fmt.Errorf("%s.security must be tls or none", prefix)
	}
	if (s.Domain != "" && !validHost(s.Domain)) || !optionalPort(s.ListenPort) || !optionalPort(s.PublicPort) ||
		((s.Enabled || s.UUID != "") && !uuidPattern.MatchString(s.UUID)) {
		return fmt.Errorf("%s has an invalid domain, port, or UUID", prefix)
	}
	if (s.Cert.CertFile == "") != (s.Cert.KeyFile == "") {
		return fmt.Errorf("%s certificate and key paths must be provided together", prefix)
	}
	if err := validateCert(prefix+".cert", s.Cert); err != nil {
		return err
	}
	if s.Enabled {
		if err := ports.add(prefix+".listenPort", s.ListenPort); err != nil {
			return err
		}
	}
	names, mappingPorts := make(map[string]bool), make(listeners)
	for i, m := range s.Mappings {
		field := fmt.Sprintf("%s.mappings[%d]", prefix, i)
		if !tagPattern.MatchString(m.Name) || names[m.Name] || (m.Tag != "" && !tagPattern.MatchString(m.Tag)) || !validProtocol(m.Proto) {
			return fmt.Errorf("%s requires a valid unique name, tag, and protocol", field)
		}
		names[m.Name] = true
		if err := mappingPorts.add(field+".extPort", m.ExtPort); err != nil {
			return err
		}
		if m.ExtPort == s.ListenPort {
			return fmt.Errorf("%s.extPort conflicts with the tunnel listener", field)
		}
		if s.Enabled {
			if err := ports.add(field+".extPort", m.ExtPort); err != nil {
				return err
			}
		} else if ports[m.ExtPort] != "" {
			return fmt.Errorf("%s.extPort conflicts with a forward", field)
		}
	}
	return nil
}

func (p *ReverseProxyConfig) validate(ports listeners) error {
	if (p.Cert.CertFile == "") != (p.Cert.KeyFile == "") {
		return errors.New("proxy certificate and key paths must be provided together")
	}
	if err := validateCert("proxy.cert", p.Cert); err != nil {
		return err
	}
	if p.Enabled {
		if err := ports.add("proxy.listenPort", p.ListenPort); err != nil {
			return err
		}
	} else if !optionalPort(p.ListenPort) {
		return errors.New("proxy.listenPort must be in 1–65535")
	}
	names, domains := make(map[string]bool), make(map[string]bool)
	for i, r := range p.Routes {
		field := fmt.Sprintf("proxy.routes[%d]", i)
		if !tagPattern.MatchString(r.Name) || names[r.Name] {
			return fmt.Errorf("%s.name must be valid and unique", field)
		}
		names[r.Name] = true
		d := strings.ToLower(strings.TrimSpace(r.Domain))
		if !validDomain(d) || domains[d] {
			return fmt.Errorf("%s.domain must be valid and unique", field)
		}
		domains[d] = true
		u, err := url.Parse(r.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s.upstream must be a valid http or https URL", field)
		}
	}
	return nil
}

func (st *State) ActiveCertificate() *CertConfig {
	switch st.Role {
	case "server":
		if st.Server != nil {
			return &st.Server.Cert
		}
	case "landing":
		if st.Landing != nil {
			return &st.Landing.Cert
		}
	case "relay":
		if st.Relay != nil {
			if r := st.Relay.RproxyS; r != nil && r.Enabled && r.EffectiveSecurity() == "tls" {
				return &r.Cert
			}
		}
	case "client":
		if st.Client != nil {
			for _, f := range []*FwdConfig{st.Client.Fwd0, st.Client.Fwd1} {
				if f != nil && f.Enabled {
					return &f.Cert
				}
			}
		}
	}
	if st.Proxy != nil && st.Proxy.Enabled {
		return &st.Proxy.Cert
	}
	return nil
}

func (s *ServerConfig) validate(role string, ports listeners) error {
	if role != "relay" || s.Domain != "" {
		if !validDomain(s.Domain) {
			return errors.New("server.domain must be a valid domain")
		}
	}
	if role != "relay" || s.Port != 0 {
		if err := ports.add("server.port", s.Port); err != nil {
			return err
		}
	}
	if role != "relay" || s.Path != "" {
		if err := checkPath("server.path", s.Path, true); err != nil {
			return err
		}
	}
	if (s.ConnectHost != "" && !validHost(s.ConnectHost)) || !optionalPort(s.ConnectPort) || !optionalPort(s.PublicPort) {
		return errors.New("server connect host or public/connect port is invalid")
	}
	if s.ForwardEngine != "" && s.ForwardEngine != "auto" && s.ForwardEngine != "nft" && s.ForwardEngine != "xray" {
		return errors.New("server.forwardEngine must be auto, nft, or xray")
	}
	if err := validateUsers("server.users", s.Users); err != nil {
		return err
	}
	if err := validateCert("server.cert", s.Cert); err != nil {
		return err
	}
	for i, forward := range s.Forwards {
		field := fmt.Sprintf("server.forwards[%d]", i)
		if err := ports.add(field+".listenPort", forward.ListenPort); err != nil {
			return err
		}
		if !validHost(forward.TargetHost) || !validPort(forward.TargetPort) || !optionalPort(forward.PublicPort) {
			return fmt.Errorf("%s has an invalid target host or port", field)
		}
		if !validProtocol(forward.Proto) {
			return fmt.Errorf("%s.proto must be tcp, udp, or tcp,udp", field)
		}
	}
	if err := validateRproxyS("server.rproxyS", s.RproxyS, ports); err != nil {
		return err
	}
	if s.Warp != nil {
		if err := validateCIDRs("server.warp.address", s.Warp.Address); err != nil {
			return err
		}
	}
	return nil
}

func validHTTPS(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || !validHost(parsed.Hostname()) || parsed.User != nil {
		return false
	}
	if parsed.Port() == "" {
		return !strings.HasSuffix(parsed.Host, ":")
	}
	port, err := strconv.Atoi(parsed.Port())
	return err == nil && validPort(port)
}

func validProtocol(value string) bool {
	return value == "" || value == "tcp" || value == "udp" || value == "tcp,udp"
}

func validateCIDRs(field string, values []string) error {
	for _, value := range values {
		if _, err := netip.ParsePrefix(value); err != nil {
			return fmt.Errorf("%s must contain valid CIDRs", field)
		}
	}
	return nil
}

func (c *ClientConfig) validate(ports listeners) error {
	if !tagPattern.MatchString(c.LanInterface) || len(c.LanInterface) > 15 {
		return errors.New("client.lanInterface must be a valid interface name")
	}
	if err := validateCIDRs("client.lanCidr", []string{c.LanCIDR}); err != nil {
		return err
	}
	for _, addr := range c.ChinaDNS {
		if !validEndpoint(addr) {
			return errors.New("client.chinaDns must contain IP addresses or IP:port endpoints")
		}
	}
	if c.FallbackDoH != "" && !validHTTPS(c.FallbackDoH) {
		return errors.New("client.fallbackDoh must be an HTTPS URL")
	}
	hosts := make(map[string]bool)
	for i, host := range c.Hosts {
		name := strings.ToLower(strings.TrimSuffix(host.Domain, "."))
		if !validDomain(host.Domain) || !validIP(host.IP) || hosts[name] {
			return fmt.Errorf("client.hosts[%d] requires a valid unique domain and IP", i)
		}
		hosts[name] = true
	}
	if err := c.validateRouting(); err != nil {
		return err
	}
	for _, feature := range []struct {
		field string
		fwd   *FwdConfig
		port  int
	}{{"client.fwd0", c.Fwd0, 18443}, {"client.fwd1", c.Fwd1, 18444}} {
		if feature.fwd != nil {
			if err := feature.fwd.validate(feature.field, feature.port, ports); err != nil {
				return err
			}
		}
	}
	if c.WireGuard != nil {
		if err := c.WireGuard.validate(ports); err != nil {
			return err
		}
	}
	if c.RproxyC != nil {
		if err := c.RproxyC.validate(); err != nil {
			return err
		}
	}
	forwardNames := make(map[string]bool)
	for i, f := range c.Forwards {
		field := fmt.Sprintf("client.forwards[%d]", i)
		if strings.TrimSpace(f.Name) == "" || forwardNames[f.Name] || !validHost(f.TargetHost) ||
			!validPort(f.TargetPort) || !optionalPort(f.PublicPort) || !validProtocol(f.Proto) {
			return fmt.Errorf("%s requires a unique name and valid target, ports, and protocol", field)
		}
		forwardNames[f.Name] = true
		if err := ports.add(field+".listenPort", f.ListenPort); err != nil {
			return err
		}
	}
	if err := validateRproxyS("client.rproxyS", c.RproxyS, ports); err != nil {
		return err
	}
	if c.Adblock != nil {
		for _, domains := range [][]string{c.Adblock.Allow, c.Adblock.Block} {
			for _, domain := range domains {
				if !validDomain(domain) {
					return errors.New("client.adblock lists must contain valid domains")
				}
			}
		}
	}
	return nil
}

func (c *ClientConfig) validateRouting() error {
	nodes := make(map[string]bool)
	outbounds := map[string]bool{"direct": true, "block": true, "proxy": true}
	for i, node := range c.Nodes {
		field := fmt.Sprintf("client.nodes[%d]", i)
		if !tagPattern.MatchString(node.Tag) || outbounds[node.Tag] {
			return fmt.Errorf("%s.tag must be valid, unique, and distinct from built-in outbounds", field)
		}
		if !validHost(node.Domain) || (node.SNI != "" && !validHost(node.SNI)) ||
			(node.WSHost != "" && !validHost(node.WSHost)) || !validPort(node.Port) || node.AlterID < 0 || node.AlterID > 65535 {
			return fmt.Errorf("%s has an invalid domain, SNI, or port", field)
		}
		if !uuidPattern.MatchString(node.UUID) {
			return fmt.Errorf("%s.uuid must be a standard UUID", field)
		}
		if node.Transport != "tcp" || node.Path != "" {
			if err := checkPath(field+".path", node.Path, true); err != nil {
				return err
			}
		}
		if node.DoHPath != "" {
			if err := checkPath(field+".dohPath", node.DoHPath, true); err != nil {
				return err
			}
		}
		nodes[node.Tag], outbounds[node.Tag] = true, true
	}
	if (len(nodes) != 0 || c.PrimaryTag != "") && !nodes[c.PrimaryTag] {
		return errors.New("client.primaryTag must reference a node")
	}
	if c.Routing == nil {
		return nil
	}
	groups := make(map[string]bool)
	for i, group := range c.Routing.Groups {
		if !tagPattern.MatchString(group.Tag) || nodes[group.Tag] || groups[group.Tag] {
			return fmt.Errorf("client.routing.groups[%d].tag must be valid and unique", i)
		}
		for _, tag := range group.Nodes {
			if !nodes[tag] {
				return fmt.Errorf("client.routing.groups[%d].nodes must reference existing nodes", i)
			}
		}
		groups[group.Tag], outbounds[group.Tag] = true, true
	}
	validateTarget := func(field, outbound, group string) error {
		if (outbound == "") == (group == "") {
			return fmt.Errorf("%s must specify exactly one outbound or group", field)
		}
		if (outbound != "" && !outbounds[outbound]) || (group != "" && !outbounds[group]) {
			return fmt.Errorf("%s references an unknown outbound or group", field)
		}
		return nil
	}
	presets := make(map[string]bool)
	for i, rule := range c.Routing.Presets {
		field := fmt.Sprintf("client.routing.presets[%d]", i)
		// Keep these names aligned with the built-in rules catalog.
		switch rule.Name {
		case "ai", "netflix", "disney", "youtube", "tiktok", "spotify", "telegram",
			"twitter", "google", "apple", "microsoft", "github", "ads", "hdh", "tvb", "bahamut", "steam":
		default:
			return fmt.Errorf("%s.name is not a known preset", field)
		}
		if presets[rule.Name] {
			return fmt.Errorf("%s.name must be unique", field)
		}
		presets[rule.Name] = true
		if err := validateTarget(field, rule.Outbound, rule.Group); err != nil {
			return err
		}
	}
	lan := make(map[string]bool)
	for i, rule := range c.Routing.Lan {
		field := fmt.Sprintf("client.routing.lan[%d]", i)
		if !tagPattern.MatchString(rule.Name) || lan[rule.Name] {
			return fmt.Errorf("%s.name must be valid and unique", field)
		}
		lan[rule.Name] = true
		if len(rule.Source) == 0 {
			return fmt.Errorf("%s.source must contain at least one IP or CIDR", field)
		}
		if err := validateRoutingSources(field, rule.Source); err != nil {
			return err
		}
		if err := validateTarget(field, rule.Outbound, rule.Group); err != nil {
			return err
		}
	}
	for i, rule := range c.Routing.Rules {
		field := fmt.Sprintf("client.routing.rules[%d]", i)
		if err := validateTarget(field, rule.Outbound, rule.Group); err != nil {
			return err
		}
		if err := validateRoutingSources(field, rule.Source); err != nil {
			return err
		}
		for _, ip := range rule.IP {
			if strings.HasPrefix(ip, "geoip:") || strings.HasPrefix(ip, "ext:") {
				continue
			}
			if validIP(ip) || tagPattern.MatchString(ip) {
				continue
			}
			if err := validateCIDRs(field+".ip", []string{ip}); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRoutingSources(field string, sources []string) error {
	for i, source := range sources {
		if _, err := netip.ParsePrefix(source); err != nil && !validIP(source) {
			return fmt.Errorf("%s.source[%d] must be an IP or CIDR", field, i)
		}
	}
	return nil
}

func (f *FwdConfig) EffectivePort(defaultPort int) int {
	if f.ListenPort != 0 {
		return f.ListenPort
	}
	return defaultPort
}

func (f *FwdConfig) validate(field string, defaultPort int, ports listeners) error {
	if f.Transport != "" && f.Transport != "tcp" && f.Transport != "xhttp" {
		return fmt.Errorf("%s.transport must be xhttp or tcp", field)
	}
	if f.Enabled {
		if err := ports.add(field+".listenPort", f.EffectivePort(defaultPort)); err != nil {
			return err
		}
	}
	if !optionalPort(f.ListenPort) || !optionalPort(f.PublicPort) {
		return fmt.Errorf("%s contains an invalid port", field)
	}
	if (f.Domain != "" && !validDomain(f.Domain)) || (f.PublicHost != "" && !validHost(f.PublicHost)) {
		return fmt.Errorf("%s contains an invalid domain or public host", field)
	}
	if f.Path != "" {
		if err := checkPath(field+".path", f.Path, true); err != nil {
			return err
		}
	}
	if err := validateUsers(field+".users", f.Users); err != nil {
		return err
	}
	return validateCert(field+".cert", f.Cert)
}

func (wg *WireGuardConfig) validate(ports listeners) error {
	if wg.Enabled {
		if err := ports.add("client.wireguard.listenPort", wg.ListenPort); err != nil {
			return err
		}
	}
	if !optionalPort(wg.ListenPort) || !optionalPort(wg.PublicPort) ||
		(wg.EndpointHost != "" && !validHost(wg.EndpointHost)) {
		return errors.New("client.wireguard contains an invalid endpoint host or port")
	}
	if wg.SubnetCIDR != "" {
		if err := validateCIDRs("client.wireguard.subnetCidr", []string{wg.SubnetCIDR}); err != nil {
			return err
		}
	}
	if wg.PrivateKeyFile != "" {
		if err := checkPath("client.wireguard.privateKeyFile", wg.PrivateKeyFile, false); err != nil {
			return err
		}
	}
	for i, peer := range wg.Peers {
		field := fmt.Sprintf("client.wireguard.peers[%d]", i)
		if peer.Address != "" {
			if err := validateCIDRs(field+".address", []string{peer.Address}); err != nil {
				return err
			}
		}
		if err := validateCIDRs(field+".allowedIps", peer.AllowedIPs); err != nil {
			return err
		}
		if peer.PrivateKeyFile != "" {
			if err := checkPath(field+".privateKeyFile", peer.PrivateKeyFile, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *RproxyConfig) validate() error {
	if r.Security != "" && r.Security != "tls" && r.Security != "none" {
		return errors.New("client.rproxyC.security must be tls or none")
	}
	if (r.Enabled || r.UUID != "") && !uuidPattern.MatchString(r.UUID) {
		return errors.New("client.rproxyC.uuid must be a standard UUID")
	}
	if ((r.Enabled || r.ServerHost != "") && !validHost(r.ServerHost)) ||
		(r.Enabled && !validPort(r.ServerPort)) || !optionalPort(r.ServerPort) ||
		(r.SNI != "" && !validHost(r.SNI)) {
		return errors.New("client.rproxyC has an invalid server host, SNI, or port")
	}
	for i, mapping := range r.Mappings {
		if !validPort(mapping.ExtPort) || !validPort(mapping.TargetPort) ||
			!validHost(mapping.TargetHost) || !validProtocol(mapping.Proto) {
			return fmt.Errorf("client.rproxyC.mappings[%d] has an invalid port, host, or protocol", i)
		}
	}
	return nil
}

func (st *State) Redact() *State {
	if st == nil {
		return nil
	}
	// All schema types consist of JSON-compatible values.
	data, _ := json.Marshal(st)
	var copy State
	_ = json.Unmarshal(data, &copy)
	if server := copy.Server; server != nil {
		redactUsers(server.Users)
		redact(&server.Cert.Token)
		if server.RproxyS != nil {
			redact(&server.RproxyS.UUID)
			redact(&server.RproxyS.Cert.Token)
		}
		if server.Warp != nil {
			redact(&server.Warp.PrivateKey)
		}
	}
	if l := copy.Landing; l != nil {
		redactUsers(l.Users)
		redact(&l.Cert.Token)
		if l.Warp != nil {
			redact(&l.Warp.PrivateKey)
		}
	}
	if copy.Relay != nil && copy.Relay.RproxyS != nil {
		redact(&copy.Relay.RproxyS.UUID)
		redact(&copy.Relay.RproxyS.Cert.Token)
	}
	if copy.Proxy != nil {
		redact(&copy.Proxy.Cert.Token)
	}
	if client := copy.Client; client != nil {
		if client.RproxyS != nil {
			redact(&client.RproxyS.UUID)
			redact(&client.RproxyS.Cert.Token)
		}
		for i := range client.Nodes {
			redact(&client.Nodes[i].UUID)
		}
		for _, fwd := range []*FwdConfig{client.Fwd0, client.Fwd1} {
			if fwd != nil {
				redactUsers(fwd.Users)
				redact(&fwd.Cert.Token)
			}
		}
		if client.RproxyC != nil {
			redact(&client.RproxyC.UUID)
		}
		if wg := client.WireGuard; wg != nil {
			redact(&wg.PrivateKey)
			for i := range wg.Peers {
				redact(&wg.Peers[i].PrivateKey)
				redact(&wg.Peers[i].PresharedKey)
			}
		}
	}
	if copy.DDNS != nil {
		redact(&copy.DDNS.Token)
	}
	if copy.UI != nil {
		redact(&copy.UI.PasswordHash)
	}
	return &copy
}

func redactUsers(users []User) {
	for i := range users {
		redact(&users[i].UUID)
	}
}

func redact(value *string) {
	if *value != "" {
		*value = "***"
	}
}
