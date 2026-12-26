package webui

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/stuinx/vey/internal/app"
	"github.com/stuinx/vey/internal/kernel"
	"github.com/stuinx/vey/internal/rules"
	"github.com/stuinx/vey/internal/speedtest"
	"github.com/stuinx/vey/internal/state"
)

type operations interface {
	CertImport(context.Context, app.CertImportRequest) error
	UISet(context.Context, func(*state.UIConfig)) error
	NodeAdd(context.Context, state.NodeConfig, bool) error
	NodeRename(context.Context, string, string) error
	NodeDel(context.Context, string, string) error
	RoutingGroupAdd(context.Context, state.PolicyGroup) error
	RoutingGroupUpdate(context.Context, state.PolicyGroup) error
	RoutingGroupDel(context.Context, string) error
	RoutingPresetSet(context.Context, string, string, string) error
	RoutingPresetDel(context.Context, string) error
	RoutingLanAdd(context.Context, string, []string, string, string) error
	RoutingLanDel(context.Context, string) error
	HostsList(context.Context) ([]state.HostEntry, error)
	HostsAdd(context.Context, string, string) error
	HostsDel(context.Context, string) error
	WGStatus(context.Context) (app.WGInfo, error)
	WGPeerList(context.Context) ([]app.WGPeerInfo, error)
	WGPeerAdd(context.Context, string, string, string) error
	WGPeerDel(context.Context, string) error
	WGToggle(context.Context, bool, string) error
	RproxySummary(context.Context) (rproxyView, error)
	RproxyMappingAdd(context.Context, mappingRequest) error
	RproxyMappingDel(context.Context, string) error
	RproxyStop(context.Context) error
	FwdStatus(context.Context) (map[string]app.FwdStatus, error)
	FwdSetTransport(context.Context, string, string) error
	FwdDisable(context.Context, string) error
	ProxyStop(context.Context) error
	ProxyStart(context.Context) error
	ProxyRestart(context.Context) error
	RebootSystem(context.Context) error
	WanIP(context.Context) (speedtest.WanIPResult, error)
	Bandwidth(context.Context, string) (speedtest.BandwidthResult, error)
	Kernel(context.Context) (kernel.Info, error)
	Backup(context.Context) ([]byte, error)
	Restore(context.Context, []byte) error
}

func importCertificate(a operations, allowed bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowed {
			failure(w, http.StatusForbidden, "请先在终端配置 Web UI 用户")
			return
		}
		const maxUpload = 2 << 20
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/zip" {
			failure(w, http.StatusUnsupportedMediaType, "请上传 ZIP 证书包")
			return
		}
		if r.ContentLength > maxUpload {
			failure(w, http.StatusRequestEntityTooLarge, "证书包不得超过 2 MiB")
			return
		}
		file, err := os.CreateTemp("", "vey-ui-cert-*.zip")
		if err != nil {
			operationError(w, err)
			return
		}
		defer os.Remove(file.Name())
		// Read at most one extra byte to detect oversized chunked uploads.
		n, copyErr := io.Copy(file, io.LimitReader(r.Body, maxUpload+1))
		closeErr := file.Close()
		switch {
		case n > maxUpload:
			failure(w, http.StatusRequestEntityTooLarge, "证书包不得超过 2 MiB")
		case copyErr != nil || closeErr != nil || n == 0:
			failure(w, http.StatusBadRequest, "无法读取证书包")
		default:
			mutation(w, a.CertImport(r.Context(), app.CertImportRequest{ZipPath: file.Name()}))
		}
	}
}

type routingView struct {
	Groups        []state.PolicyGroup `json:"groups"`
	Presets       []state.PresetRule  `json:"presets"`
	PresetCatalog []presetView        `json:"presetCatalog"`
	Lan           []state.LanRule     `json:"lan"`
	Rules         []state.RoutingRule `json:"rules"`
}

type presetView struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Category string   `json:"category"`
	Hint     string   `json:"hint,omitempty"`
	Domain   []string `json:"domain,omitempty"`
	IP       []string `json:"ip,omitempty"`
}

func routingOverview(a dashboard) func(context.Context) (routingView, error) {
	return func(ctx context.Context) (routingView, error) {
		cfg, err := a.RoutingList(ctx)
		if err != nil {
			return routingView{}, err
		}
		view := routingView{Groups: nonNil(cfg.Groups), Presets: nonNil(cfg.Presets), Lan: nonNil(cfg.Lan), Rules: nonNil(cfg.Rules)}
		for _, p := range rules.Presets() {
			view.PresetCatalog = append(view.PresetCatalog, presetView(p))
		}
		return view, nil
	}
}

func nonNil[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

type mappingRequest struct {
	Name       string `json:"name"`
	ExtPort    int    `json:"extPort"`
	TargetHost string `json:"targetHost,omitempty"`
	TargetPort int    `json:"targetPort,omitempty"`
	Proto      string `json:"proto,omitempty"`
	Tag        string `json:"tag,omitempty"`
}

type rproxyView struct {
	Role     string           `json:"role"`
	Enabled  bool             `json:"enabled"`
	Host     string           `json:"host,omitempty"`
	Port     int              `json:"port,omitempty"`
	Security string           `json:"security,omitempty"`
	Mappings []mappingRequest `json:"mappings"`
}

type liveDashboard struct {
	*app.App
	opts Options
}

func (a liveDashboard) NodeDel(ctx context.Context, tag, replacement string) error {
	return a.NodeDelAuto(ctx, tag, replacement)
}

func (a liveDashboard) RproxySummary(ctx context.Context) (rproxyView, error) {
	role, err := a.DeploymentRole()
	if err != nil {
		return rproxyView{}, err
	}
	view := rproxyView{Role: role, Mappings: []mappingRequest{}}
	if role == "relay" {
		info, err := a.RproxyServerList(ctx)
		if err != nil {
			return rproxyView{}, err
		}
		view.Enabled, view.Host, view.Port, view.Security = info.Enabled, info.Domain, info.PublicPort, info.Security
		for _, m := range info.Mappings {
			view.Mappings = append(view.Mappings, mappingRequest{Name: m.Name, ExtPort: m.ExtPort, Proto: m.Proto, Tag: m.Tag})
		}
	} else {
		info, err := a.RproxyList(ctx)
		if err != nil {
			return rproxyView{}, err
		}
		view.Enabled, view.Host, view.Port, view.Security = info.Enabled, info.ServerHost, info.ServerPort, info.Security
		for _, m := range info.Mappings {
			view.Mappings = append(view.Mappings, mappingRequest{Name: m.Name, Tag: m.Tag, ExtPort: m.ExtPort, Proto: m.Proto, TargetHost: m.TargetHost, TargetPort: m.TargetPort})
		}
	}
	return view, nil
}

func (a liveDashboard) RproxyMappingAdd(ctx context.Context, m mappingRequest) error {
	role, err := a.DeploymentRole()
	if err != nil {
		return err
	}
	if role == "relay" {
		if m.TargetHost != "" || m.TargetPort != 0 {
			return invalidInput
		}
		return a.RproxyServerAdd(ctx, m.Name, m.ExtPort, m.Proto, m.Tag)
	}
	if m.TargetHost == "" || !validPort(m.TargetPort) {
		return invalidInput
	}
	return a.RproxyAdd(ctx, m.Name, m.ExtPort, m.TargetHost, m.TargetPort, m.Proto, m.Tag)
}

func (a liveDashboard) RproxyMappingDel(ctx context.Context, name string) error {
	role, err := a.DeploymentRole()
	if err != nil {
		return err
	}
	if role == "relay" {
		return a.RproxyServerDel(ctx, name)
	}
	return a.RproxyDel(ctx, name)
}

func (a liveDashboard) RproxyStop(ctx context.Context) error {
	role, err := a.DeploymentRole()
	if err != nil {
		return err
	}
	if role == "relay" {
		return a.RproxyServerDisable(ctx)
	}
	return a.RproxyDisable(ctx)
}

func (a liveDashboard) WanIP(ctx context.Context) (speedtest.WanIPResult, error) {
	return speedtest.CheckWanIP(ctx, a.opts.WanIP), nil
}
func (a liveDashboard) Bandwidth(ctx context.Context, tag string) (speedtest.BandwidthResult, error) {
	opts := a.opts.Bandwidth
	if tag != "" {
		nodes, err := a.NodeList(ctx)
		if err != nil {
			return speedtest.BandwidthResult{}, err
		}
		if !slices.ContainsFunc(nodes, func(node app.NodeSummary) bool { return node.Tag == tag }) {
			return speedtest.BandwidthResult{}, invalidInput
		}
		if opts.Socks == "" {
			opts.Socks, opts.SocksUser, opts.SocksPass = speedtest.ProbeSocksAddr, tag, speedtest.ProbeSocksPass
		}
	}
	res := speedtest.MeasureBandwidth(ctx, opts)
	res.Tag = tag
	return res, nil
}
func (a liveDashboard) Kernel(ctx context.Context) (kernel.Info, error) {
	return (kernel.Options{}).Status(ctx), nil
}

func safeLabel(s string) bool { return label.MatchString(s) && !credentialShape.MatchString(s) }
func validPort(n int) bool    { return n >= 1 && n <= 65535 }

func removeNamed(del func(context.Context, string) error) http.HandlerFunc {
	return post(func(ctx context.Context, req struct {
		Name string `json:"name"`
		Tag  string `json:"tag"`
	}) error {
		name := req.Name
		if name == "" {
			name = req.Tag
		} else if req.Tag != "" {
			return invalidInput
		}
		if !safeLabel(name) {
			return invalidInput
		}
		return del(ctx, name)
	})
}

type nodeAddRequest struct {
	Tag     string `json:"tag"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	UUID    string `json:"uuid"`
	Path    string `json:"path"`
	TLS     *bool  `json:"tls"`
	Primary bool   `json:"primary"`
}

func registerNodeMutations(api *http.ServeMux, a operations) {
	api.HandleFunc("POST /api/nodes", post(func(ctx context.Context, req nodeAddRequest) error {
		host := strings.TrimSpace(req.Host)
		if req.Port == 0 {
			req.Port = 443
		}
		if req.Path == "" {
			req.Path = "/xhttp"
		}
		if !safeLabel(req.Tag) || host == "" || credentialShape.MatchString(host) ||
			strings.TrimSpace(req.UUID) == "" || !validPort(req.Port) {
			return invalidInput
		}
		tls := req.TLS == nil || *req.TLS
		return a.NodeAdd(ctx, state.NodeConfig{Tag: req.Tag, Domain: host, Port: req.Port, UUID: req.UUID,
			Path: req.Path, Protocol: "vless", Transport: "xhttp", TLS: tls, HasDoH: tls}, req.Primary)
	}))
	api.HandleFunc("POST /api/nodes/rename", post(func(ctx context.Context, req struct {
		OldTag string `json:"oldTag"`
		NewTag string `json:"newTag"`
	}) error {
		if !safeLabel(req.OldTag) || !safeLabel(req.NewTag) {
			return invalidInput
		}
		return a.NodeRename(ctx, req.OldTag, req.NewTag)
	}))
	api.HandleFunc("DELETE /api/nodes", post(func(ctx context.Context, req struct {
		Tag         string `json:"tag"`
		Replacement string `json:"replacement"`
	}) error {
		if !safeLabel(req.Tag) || (req.Replacement != "" && !safeLabel(req.Replacement)) {
			return invalidInput
		}
		return a.NodeDel(ctx, req.Tag, req.Replacement)
	}))
}

func registerOperations(api *http.ServeMux, a dashboard) {
	api.HandleFunc("GET /api/wanip", get(a.WanIP))
	api.HandleFunc("GET /api/kernel", get(a.Kernel))
	api.HandleFunc("POST /api/nodes/bandwidth", func(w http.ResponseWriter, r *http.Request) {
		req, ok := body[tagRequest](w, r, true)
		if !ok {
			return
		}
		if req.Tag != "" && !safeLabel(req.Tag) {
			operationError(w, invalidInput)
			return
		}
		res, err := a.Bandwidth(r.Context(), req.Tag)
		switch {
		case errors.Is(err, invalidInput):
			operationError(w, err)
		case err != nil:
			failure(w, http.StatusServiceUnavailable, "无法执行测速")
		default:
			reply(w, http.StatusOK, res)
		}
	})
	api.HandleFunc("POST /api/proxy", post(func(ctx context.Context, req struct {
		Action string `json:"action"`
	}) error {
		switch req.Action {
		case "stop":
			return a.ProxyStop(ctx)
		case "start":
			return a.ProxyStart(ctx)
		case "restart":
			return a.ProxyRestart(ctx)
		default:
			return invalidInput
		}
	}))
	api.HandleFunc("POST /api/reboot", post(func(ctx context.Context, req struct {
		Confirm bool `json:"confirm"`
	}) error {
		if !req.Confirm {
			return invalidInput
		}
		return a.RebootSystem(ctx)
	}))
	api.HandleFunc("GET /api/routing", get(routingOverview(a)))
	api.HandleFunc("POST /api/routing/groups", routingGroupChange(a.RoutingGroupAdd))
	api.HandleFunc("PUT /api/routing/groups", routingGroupChange(a.RoutingGroupUpdate))
	api.HandleFunc("DELETE /api/routing/groups", removeNamed(a.RoutingGroupDel))
	api.HandleFunc("POST /api/routing/presets", post(func(ctx context.Context, req state.PresetRule) error {
		if _, ok := rules.LookupPreset(req.Name); !ok || !validRoutingTarget(req.Outbound, req.Group) {
			return invalidInput
		}
		return a.RoutingPresetSet(ctx, req.Name, req.Outbound, req.Group)
	}))
	api.HandleFunc("DELETE /api/routing/presets", removeNamed(a.RoutingPresetDel))
	api.HandleFunc("POST /api/routing/lan", post(func(ctx context.Context, req state.LanRule) error {
		if !safeLabel(req.Name) || len(req.Source) == 0 || !validRoutingTarget(req.Outbound, req.Group) {
			return invalidInput
		}
		return a.RoutingLanAdd(ctx, req.Name, req.Source, req.Outbound, req.Group)
	}))
	api.HandleFunc("DELETE /api/routing/lan", removeNamed(a.RoutingLanDel))
	api.HandleFunc("GET /api/hosts", get(a.HostsList))
	api.HandleFunc("POST /api/hosts", post(func(ctx context.Context, req state.HostEntry) error {
		if !dnsName.MatchString(req.Domain) || credentialShape.MatchString(req.Domain) {
			return invalidInput
		}
		return a.HostsAdd(ctx, req.Domain, req.IP)
	}))
	api.HandleFunc("DELETE /api/hosts", post(func(ctx context.Context, req struct {
		Domain string `json:"domain"`
	}) error {
		if !dnsName.MatchString(req.Domain) || credentialShape.MatchString(req.Domain) {
			return invalidInput
		}
		return a.HostsDel(ctx, req.Domain)
	}))
	api.HandleFunc("GET /api/wg", get(func(ctx context.Context) (any, error) {
		info, err := a.WGStatus(ctx)
		if err != nil {
			return nil, err
		}
		peers, err := a.WGPeerList(ctx)
		if err != nil {
			return nil, err
		}
		type peerView struct {
			Name    string `json:"name"`
			Address string `json:"address"`
		}
		view := make([]peerView, 0, len(peers))
		for _, p := range peers {
			view = append(view, peerView{p.Name, p.Address})
		}
		return struct {
			Enabled    bool       `json:"enabled"`
			Interface  string     `json:"interface"`
			Endpoint   string     `json:"endpoint"`
			Subnet     string     `json:"subnet"`
			ListenPort int        `json:"listenPort"`
			PublicPort int        `json:"publicPort"`
			MTU        int        `json:"mtu"`
			Peers      []peerView `json:"peers"`
		}{info.Enabled, info.Interface, info.Endpoint, info.Subnet, info.ListenPort, info.PublicPort, info.MTU, view}, nil
	}))
	api.HandleFunc("POST /api/wg/peers", post(func(ctx context.Context, req app.WGPeerInfo) error {
		if !safeLabel(req.Name) {
			return invalidInput
		}
		return a.WGPeerAdd(ctx, req.Name, req.Address, req.PublicKey)
	}))
	api.HandleFunc("DELETE /api/wg/peers", removeNamed(a.WGPeerDel))
	api.HandleFunc("POST /api/wg/toggle", post(func(ctx context.Context, req struct {
		Enabled  *bool  `json:"enabled"`
		Endpoint string `json:"endpoint"`
	}) error {
		if req.Enabled == nil || credentialShape.MatchString(req.Endpoint) {
			return invalidInput
		}
		return a.WGToggle(ctx, *req.Enabled, req.Endpoint)
	}))
	api.HandleFunc("GET /api/rproxy", get(a.RproxySummary))
	api.HandleFunc("POST /api/rproxy/mappings", post(func(ctx context.Context, m mappingRequest) error {
		if !safeLabel(m.Name) || !validPort(m.ExtPort) || (m.Tag != "" && !safeLabel(m.Tag)) || credentialShape.MatchString(m.TargetHost) {
			return invalidInput
		}
		switch m.Proto {
		case "", "tcp", "udp", "tcp,udp":
		default:
			return invalidInput
		}
		return a.RproxyMappingAdd(ctx, m)
	}))
	api.HandleFunc("DELETE /api/rproxy/mappings", removeNamed(a.RproxyMappingDel))
	api.HandleFunc("POST /api/rproxy/disable", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := body[struct{}](w, r, true); ok {
			mutation(w, a.RproxyStop(r.Context()))
		}
	})
	api.HandleFunc("GET /api/fwd", get(a.FwdStatus))
	type fwdRequest struct {
		Which     string `json:"which"`
		Transport string `json:"transport,omitempty"`
	}
	api.HandleFunc("POST /api/fwd/transport", post(func(ctx context.Context, req fwdRequest) error {
		if !validFwd(req.Which) || (req.Transport != "tcp" && req.Transport != "xhttp") {
			return invalidInput
		}
		return a.FwdSetTransport(ctx, req.Which, req.Transport)
	}))
	api.HandleFunc("POST /api/fwd/disable", post(func(ctx context.Context, req fwdRequest) error {
		if !validFwd(req.Which) || req.Transport != "" {
			return invalidInput
		}
		return a.FwdDisable(ctx, req.Which)
	}))
	api.HandleFunc("GET /api/backup", downloadBackup(a))
	api.HandleFunc("POST /api/backup/restore", uploadBackup(a))
}

func validFwd(which string) bool { return which == "fwd0" || which == "fwd1" }
func routingGroupChange(change func(context.Context, state.PolicyGroup) error) http.HandlerFunc {
	return post(func(ctx context.Context, g state.PolicyGroup) error {
		if !safeLabel(g.Tag) || g.Tag == "direct" || g.Tag == "proxy" || g.Tag == "block" {
			return invalidInput
		}
		switch g.Strategy {
		case "", "leastPing", "random", "roundRobin":
		default:
			return invalidInput
		}
		for _, node := range g.Nodes {
			if !safeLabel(node) {
				return invalidInput
			}
		}
		return change(ctx, g)
	})
}

func validRoutingTarget(outbound, group string) bool {
	return (outbound == "" && safeLabel(group)) || (group == "" && safeLabel(outbound))
}
