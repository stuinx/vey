package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/stuinx/vey/internal/bootstrap"
	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/ddns"
	"github.com/stuinx/vey/internal/render"
	"github.com/stuinx/vey/internal/rules"
	"github.com/stuinx/vey/internal/speedtest"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/svc"
	"github.com/stuinx/vey/internal/txn"
)

type Options = render.Options

type App struct {
	KeyGen         func() (privateKey, publicKey string, err error)
	Reboot         func(context.Context) error
	Opts           Options
	Txn            txn.Manager
	Runner         svc.Runner
	Version        string
	ValidateConfig func(context.Context, *state.State, string, []txn.Target) error
	Dialer         speedtest.DialTCP
	SSHExec        cert.SSHExecFunc
	DDNS           ddns.Client
	KeepUIRunning  bool // Requests served by vey-ui must not restart their own process.
	reapplyUI      bool
}

func NewDefault(version string) *App {
	opts := render.DefaultOptions()
	var runner svc.Runner = svc.SystemdRunner{}
	if svc.DetectInitSystem() == "openrc" {
		opts.InitSystem = "openrc"
		opts.NginxConfPath = "/etc/nginx/http.d/nginx-vey.conf"
		runner = svc.OpenRCRunner{}
	}
	return &App{
		Opts: opts, Version: version, Runner: runner,
		Txn: txn.Manager{StatePath: opts.StatePath, StatePrevPath: filepath.Join(opts.EtcDir, "state.prev.json"),
			TxnDir: filepath.Join(opts.EtcDir, ".txn"), LockPath: filepath.Join(opts.EtcDir, ".txn", "lock")},
	}
}

type InstallServerRequest struct {
	Config state.ServerConfig
	DNS    *state.DNSConfig
	IPv6   bool
}

type InstallClientRequest struct {
	Config state.ClientConfig
	DNS    *state.DNSConfig
	IPv6   bool
}

func (a *App) InstallServer(ctx context.Context, req InstallServerRequest) error {
	cfg := &req.Config.Cert
	if cfg.TokenFile == "" && cfg.Token == "" && cfg.CertFile == "" && cfg.KeyFile == "" {
		tokenPath := a.defaultCFTokenFile()
		chain, key := a.certPaths(*cfg)
		if _, err := ddns.ReadToken(tokenPath); err == nil {
			if _, err := cert.Inspect(chain, key); err == nil {
				cfg.CertFile, cfg.KeyFile, cfg.TokenFile = chain, key, tokenPath
			}
		}
	}
	return a.install(ctx, &state.State{SchemaVersion: 2, Role: "server", Server: &req.Config, DNS: req.DNS, IPv6: req.IPv6})
}

func (a *App) InstallClient(ctx context.Context, req InstallClientRequest) error {
	return a.install(ctx, &state.State{SchemaVersion: 2, Role: "client", Client: &req.Config, DNS: req.DNS, IPv6: req.IPv6})
}

func (a *App) install(ctx context.Context, candidate *state.State) error {
	return a.installDeployment(ctx, candidate, func() ([]txn.Target, error) {
		if candidate.Role == "client" {
			return a.ensureUISelfSignedTargets(candidate)
		}
		if cfg := candidate.ActiveCertificate(); cfg != nil && cfg.CertFile != "" && cfg.KeyFile != "" {
			dstChain, dstKey := a.certPaths(state.CertConfig{})
			if filepath.Clean(cfg.CertFile) != filepath.Clean(dstChain) || filepath.Clean(cfg.KeyFile) != filepath.Clean(dstKey) {
				chain, key, err := cert.ReadPair(cfg.CertFile, cfg.KeyFile)
				if err != nil {
					return nil, err
				}
				cfg.CertFile, cfg.KeyFile = dstChain, dstKey
				return []txn.Target{
					{Path: dstChain, Content: chain, Mode: 0644},
					{Path: dstKey, Content: key, Mode: 0600},
				}, nil
			}
		}
		return nil, nil
	})
}

func (a *App) installDeployment(ctx context.Context, candidate *state.State, prepare func() ([]txn.Target, error)) error {
	return a.change(ctx, func(previous *state.State) (*state.State, []txn.Target, error) {
		if previous != nil {
			return nil, nil, errors.New("state is already initialized")
		}
		targets, err := prepare()
		if err != nil {
			return nil, nil, err
		}
		if err := candidate.Validate(); err != nil {
			return nil, nil, err
		}
		if err := a.ensureRuntime(ctx, candidate); err != nil {
			return nil, nil, err
		}
		return candidate, targets, nil
	}, true)
}

func (a *App) ensureRuntime(ctx context.Context, st *state.State) error {
	if a.Opts.SkipBootstrap {
		return nil
	}
	opts := bootstrap.Options{Out: os.Stderr, NoDoH: st.DNS != nil && st.DNS.Mode == "none"}
	if a.Opts.XrayPath != "" {
		opts.BinDir = filepath.Dir(a.Opts.XrayPath)
	}
	if st.Relay != nil {
		opts.RelayEngine = st.Relay.Engine
		opts.RelayRproxyS = st.Relay.RproxyS != nil && st.Relay.RproxyS.Enabled
	}
	return bootstrap.EnsureRole(ctx, st.Role, opts)
}

func (a *App) Apply(ctx context.Context) error {
	copy := *a
	copy.reapplyUI = true
	return copy.edit(ctx, func(*state.State) error { return nil })
}

func (a *App) edit(ctx context.Context, edit func(*state.State) error) error {
	return a.change(ctx, func(current *state.State) (*state.State, []txn.Target, error) {
		if current == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		if err := edit(current); err != nil {
			return nil, nil, err
		}
		return current, nil, nil
	}, true)
}

type changeFunc func(*state.State) (*state.State, []txn.Target, error)

func (a *App) change(ctx context.Context, change changeFunc, deploy bool) error {
	opts := a.options()
	var previous []string
	var previousUI state.UIConfig
	var extra []txn.Target
	var detail error
	err := a.Txn.ApplyUpdate(
		func(current *state.State) (*state.State, error) {
			if err := ctx.Err(); err != nil {
				detail = err
				return nil, err
			}
			previous = a.managedServices(current)
			previousUI = uiConfig(current)
			candidate, targets, err := change(current)
			extra, detail = targets, err
			if err == nil {
				detail = candidate.Validate()
			}
			return candidate, detail
		},
		func(candidate *state.State) ([]txn.Target, error) {
			if !deploy {
				return extra, nil
			}
			files, err := a.render(candidate, a.options(), extra)
			if err != nil {
				detail = errors.New("prepare configuration: " + publicText(candidate)(err.Error()))
				return nil, detail
			}
			return append(extra, files...), nil
		},
		func(candidate *state.State, stage string, files []txn.Target) error {
			if err := ctx.Err(); err != nil {
				detail = err
				return err
			}
			if deploy && a.ValidateConfig != nil {
				if err := a.ValidateConfig(ctx, candidate, stage, files); err != nil {
					detail = errors.New("staged configuration check failed")
					return detail
				}
			}
			return nil
		},
		func(candidate *state.State, targets []txn.Target) error {
			if !deploy {
				return nil
			}
			if err := a.activate(ctx, candidate, previous); err != nil {
				detail = fmt.Errorf("service activation failed: %w", err)
				return err
			}
			if err := a.reconcileUI(ctx, uiConfig(candidate), previousUI.Enabled, a.reapplyUI || previousUI != uiConfig(candidate)); err != nil {
				detail = errors.New("Web UI activation failed")
				return err
			}
			return nil
		},
		func(prev *state.State, targets []txn.Target) error {
			// Recovery must work after cancellation and when invoked by a later process.
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*svc.DefaultActivationTimeout)
			defer cancel()
			var rendered []string
			if opts.InitSystem == "openrc" {
				rcDir, err := filepath.EvalSymlinks(opts.OpenRCDir)
				if err != nil {
					rcDir = filepath.Clean(opts.OpenRCDir)
				}
				for _, target := range targets {
					if filepath.Dir(target.Path) == rcDir {
						base := filepath.Base(target.Path)
						if strings.HasPrefix(base, "vey-") {
							rendered = append(rendered, base+".service")
						}
					}
				}
			} else {
				unitDir, err := filepath.EvalSymlinks(opts.SystemdDir)
				if err != nil {
					unitDir = filepath.Clean(opts.SystemdDir)
				}
				for _, target := range targets {
					if filepath.Dir(target.Path) == unitDir {
						unit := filepath.Base(target.Path)
						if strings.HasSuffix(unit, ".timer") || strings.HasSuffix(unit, ".service") && !isTimerService(unit) {
							rendered = append(rendered, unit)
						}
					}
				}
			}
			if len(rendered) == 0 && (!deploy || prev == nil || prev.Role != "relay") {
				return nil
			}
			containsUI := slices.Contains(rendered, "vey-ui.service")
			rendered = slices.DeleteFunc(rendered, func(unit string) bool { return unit == "vey-ui.service" })
			err := errors.Join(a.activate(recovery, prev, rendered), a.reconcileUI(recovery, uiConfig(prev), containsUI, true))
			if err == nil && prev == nil && a.Runner != nil && slices.Contains(rendered, "vey-doh-bridge.service") {
				// A vendor daemon may have loaded a snippet which the rollback removed.
				for _, service := range []string{"nginx.service", "unbound.service"} {
					if active, statusErr := a.Runner.IsActive(recovery, service); active && statusErr == nil {
						err = errors.Join(err, a.Runner.Restart(recovery, service))
					}
				}
			}
			if err != nil {
				detail = errors.New("service rollback failed; recovery is still pending")
			}
			return err
		},
	)
	if err == nil {
		return nil
	}
	if detail != nil {
		return detail
	}
	return errors.New("cannot load, commit or recover state transaction")
}

func (a *App) options() render.Options {
	opts := a.Opts
	defaults := render.DefaultOptions()
	if opts.EtcDir == "" {
		opts.EtcDir = filepath.Dir(a.Txn.StatePath)
	}
	if opts.RulesDir == "" {
		opts.RulesDir = filepath.Join(opts.EtcDir, "rules")
	}
	if opts.SystemdDir == "" {
		opts.SystemdDir = defaults.SystemdDir
	}
	if opts.OpenRCDir == "" {
		opts.OpenRCDir = defaults.OpenRCDir
	}
	if !opts.SkipBootstrap {
		for _, entry := range []struct {
			path            *string
			def, executable string
		}{
			{&opts.NFTPath, defaults.NFTPath, "nft"}, {&opts.IPPath, defaults.IPPath, "ip"},
			{&opts.SysctlPath, defaults.SysctlPath, "sysctl"}, {&opts.TCPath, defaults.TCPath, "tc"},
			{&opts.XrayPath, defaults.XrayPath, "xray"}, {&opts.MosdnsPath, defaults.MosdnsPath, "mosdns"},
		} {
			if *entry.path == "" || *entry.path == entry.def {
				if _, err := exec.LookPath(entry.def); err == nil {
					*entry.path = entry.def
				} else if path, err := exec.LookPath(entry.executable); err == nil && filepath.IsAbs(path) {
					*entry.path = path
				}
			}
		}
		if opts.RelayNFTAvailable == nil {
			path := opts.NFTPath
			if path == "" {
				path = defaults.NFTPath
			}
			_, err := exec.LookPath(path)
			available := err == nil
			opts.RelayNFTAvailable = &available
		}
	}
	opts.StatePath = a.Txn.StatePath
	return opts
}

func (a *App) render(candidate *state.State, opts render.Options, incoming []txn.Target) ([]txn.Target, error) {
	switch candidate.Role {
	case "server":
		return render.RenderServer(candidate, opts)
	case "landing":
		return render.RenderLanding(candidate, opts)
	case "relay":
		return render.RenderRelay(candidate, opts)
	case "client":
		if wg := candidate.Client.WireGuard; wg != nil && wg.PrivateKeyFile != "" {
			for _, file := range incoming {
				if file.Path == wg.PrivateKeyFile {
					renderState, client, config := *candidate, *candidate.Client, *wg
					config.PrivateKey = strings.TrimSpace(string(file.Content))
					client.WireGuard, renderState.Client = &config, &client
					candidate = &renderState
					break
				}
			}
		}
		cache, generated, err := a.compile(candidate, opts.RulesDir, incoming)
		if err != nil {
			return nil, err
		}
		if len(generated) == 0 {
			for _, asset := range []string{"geoip-lite.dat", "geosite-lite.dat"} {
				info, err := os.Stat(filepath.Join(opts.RulesDir, asset))
				if errors.Is(err, os.ErrNotExist) {
					opts.WithoutGeoAssets = true
				} else if err != nil || !info.Mode().IsRegular() {
					return nil, errors.New("cannot read deployed lite geo rules")
				}
			}
		}
		dnsLists := []string{"direct-list.txt"}
		if candidate.Client.Adblock != nil && candidate.Client.Adblock.Enabled {
			dnsLists = append(dnsLists, "adblock-list.txt")
		}
		for _, name := range dnsLists {
			path := filepath.Join(opts.RulesDir, name)
			if slices.ContainsFunc(incoming, func(t txn.Target) bool { return t.Path == path }) {
				continue
			}
			info, err := os.Stat(path)
			if errors.Is(err, os.ErrNotExist) {
				generated = append(generated, txn.Target{Path: path, Mode: 0644})
			} else if err != nil || !info.Mode().IsRegular() {
				return nil, errors.New("cannot read deployed DNS rule list")
			}
		}
		files, err := render.RenderClient(candidate, cache, opts.WithClientLANIP(candidate))
		// Publish assets before configs so a service restart can resolve their references.
		return append(generated, files...), err
	default:
		return nil, errors.New("apply supports server and client roles")
	}
}

func (a *App) compile(candidate *state.State, dir string, incoming []txn.Target) ([]byte, []txn.Target, error) {
	source := dir
	for _, target := range incoming {
		if target.Path != filepath.Join(dir, "rules-manifest.json") {
			continue
		}
		// Build lite assets using the verified incoming sources before anything goes live.
		var err error
		source, err = os.MkdirTemp(a.Txn.TxnDir, "rule-sources-")
		if err != nil {
			return nil, nil, err
		}
		defer os.RemoveAll(source)
		for _, file := range incoming {
			if filepath.Dir(file.Path) == dir {
				if err := state.WriteAtomic(filepath.Join(source, filepath.Base(file.Path)), file.Content, 0600); err != nil {
					return nil, nil, err
				}
			}
		}
		break
	}
	ip := filepath.Join(source, "geoip.dat")
	site := filepath.Join(source, "geosite.dat")
	manifest := filepath.Join(source, "rules-manifest.json")
	cache := filepath.Join(dir, "cn-nft.cache")

	existing, err := os.ReadFile(cache)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	_, ipErr := os.Stat(ip)
	_, manifestErr := os.Stat(manifest)
	if errors.Is(ipErr, os.ErrNotExist) && errors.Is(manifestErr, os.ErrNotExist) {
		return existing, nil, nil
	}
	if err := errors.Join(ipErr, manifestErr); err != nil {
		return nil, nil, err
	}
	scratch, err := os.MkdirTemp(a.Txn.TxnDir, "rules-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(scratch)
	stageCache := filepath.Join(scratch, "cn-nft.cache")
	if len(existing) > 0 {
		if err := state.WriteAtomic(stageCache, existing, 0644); err != nil {
			return nil, nil, err
		}
	}
	if _, err := rules.CompileCNSet(ip, manifest, candidate.IPv6, stageCache); err != nil {
		return nil, nil, err
	}
	ipTags, siteTags := rules.ExtractRequiredTags(candidate)
	if _, err := rules.CompileLiteGeo(ip, site, ipTags, siteTags, scratch); err != nil {
		return nil, nil, err
	}
	var targets []txn.Target
	for _, name := range []string{"cn-nft.cache", "geoip-lite.dat", "geosite-lite.dat", "lite-manifest.json"} {
		data, err := os.ReadFile(filepath.Join(scratch, name))
		if err != nil {
			return nil, nil, err
		}
		targets = append(targets, txn.Target{Path: filepath.Join(dir, name), Content: data, Mode: 0644})
	}
	return targets[0].Content, targets, nil
}

func isTimerService(unit string) bool {
	return unit == "vey-ddns.service" || unit == "vey-rules-update.service" || unit == "vey-self-update.service" || unit == "vey-cert-renew.service"
}

func (a *App) managedServices(st *state.State) []string {
	if st == nil {
		return nil
	}
	var names []string
	switch st.Role {
	case "server":
		if st.DNS != nil && st.DNS.Mode == "none" {
			names = []string{"vey-xray.service"}
		} else {
			names = []string{"vey-xray.service", "vey-doh-bridge.service"}
		}
	case "landing":
		names = []string{"vey-xray.service"}
	case "relay":
		if xray, nft := a.relayServices(st); xray || nft {
			if xray {
				names = append(names, "vey-xray.service")
			}
			if nft {
				names = append(names, "vey-relay-nft.service")
			}
		}
	case "client":
		names = []string{"vey-nft.service", "vey-xray.service", "vey-mosdns.service", "vey-tproxy.service"}
		if wg := st.Client.WireGuard; wg != nil && wg.Enabled {
			names = append(names, "vey-wg.service")
		}
	default:
		return nil
	}
	if st.DDNS != nil && st.DDNS.Enabled {
		names = append(names, "vey-ddns.timer")
	}
	if st.AutoUpdate != nil && st.AutoUpdate.Enabled {
		if st.Role == "client" {
			names = append(names, "vey-rules-update.timer")
		}
		if st.Role != "client" || st.AutoUpdate.BinaryCron != "" {
			names = append(names, "vey-self-update.timer")
		}
	}
	if render.HasCertificateRenewal(st) {
		names = append(names, "vey-cert-renew.timer")
	}
	return names
}

func (a *App) relayServices(st *state.State) (xray, nft bool) {
	r := st.Relay
	if len(r.Forwards) != 0 {
		nft = render.RelayEngine(st, a.options()) == "nft"
		xray = !nft
	}
	return xray || (r.RproxyS != nil && r.RproxyS.Enabled), nft
}

func (a *App) activate(ctx context.Context, st *state.State, previous []string) error {
	if a.Runner == nil {
		return nil
	}
	next := a.managedServices(st)
	for _, name := range previous {
		if !slices.Contains(next, name) {
			if err := errors.Join(a.Runner.Stop(ctx, name), a.Runner.Disable(ctx, name)); err != nil {
				return errors.New("cannot deactivate obsolete service")
			}
		}
	}
	if st != nil && st.Role == "server" {
		if st.DNS == nil || st.DNS.Mode != "none" {
			next = append(next, "nginx.service")
		}
		if st.DNS == nil || st.DNS.Mode == "" || st.DNS.Mode == "unbound" {
			next = append(next, "unbound.service")
		}
	}
	if st != nil && st.Proxy != nil && st.Proxy.Enabled {
		next = append(next, "nginx.service")
	}
	return svc.Activate(ctx, a.Runner, next, 0, 0)
}

func uiConfig(st *state.State) state.UIConfig {
	if st == nil || st.UI == nil {
		return state.UIConfig{}
	}
	return *st.UI
}

func (a *App) reconcileUI(ctx context.Context, next state.UIConfig, wasEnabled, changed bool) error {
	if a.Runner == nil || a.KeepUIRunning {
		return nil
	}
	const unit = "vey-ui.service"
	if !next.Enabled {
		if wasEnabled {
			return errors.Join(a.Runner.Stop(ctx, unit), a.Runner.Disable(ctx, unit))
		}
		return nil
	}
	if active, err := a.Runner.IsActive(ctx, unit); !changed && err == nil && active {
		return nil
	}
	return svc.Activate(ctx, a.Runner, []string{unit}, 0, 0)
}

func (a *App) load() (*state.State, error) {
	st, err := state.Load(a.Txn.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("state is not initialized: %w", os.ErrNotExist)
	}
	if err != nil {
		return nil, errors.New("cannot read valid Schema v2 state")
	}
	return st, nil
}

func serverOnly(st *state.State) error {
	if st.Server == nil || st.Role != "server" {
		return errors.New("operation requires the server role")
	}
	return nil
}

func clientOnly(st *state.State) error {
	if st.Client == nil || st.Role != "client" {
		return errors.New("operation requires the client role")
	}
	return nil
}

func (a *App) UserList(ctx context.Context) ([]string, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	users, err := userRecords(st)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(*users))
	for _, user := range *users {
		ids = append(ids, publicText(st)(user.ID))
	}
	return ids, nil
}

func (a *App) UserAdd(ctx context.Context, id, uuid string) error {
	if uuid == "" {
		var err error
		uuid, err = randomUUID()
		if err != nil {
			return err
		}
	}
	return a.edit(ctx, func(st *state.State) error {
		users, err := userRecords(st)
		if err != nil {
			return err
		}
		*users = append(*users, state.User{ID: id, UUID: uuid})
		return nil
	})
}

func (a *App) UserDel(ctx context.Context, id string) error {
	return a.edit(ctx, func(st *state.State) error {
		users, err := userRecords(st)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(*users, func(u state.User) bool { return u.ID == id })
		if i < 0 {
			return errors.New("user does not exist")
		}
		*users = slices.Delete(*users, i, i+1)
		return nil
	})
}

func (a *App) UserShow(ctx context.Context, id string) (string, error) {
	st, err := a.load()
	if err != nil {
		return "", err
	}
	users, err := userRecords(st)
	if err != nil {
		return "", err
	}
	for _, user := range *users {
		if user.ID == id || id == "" {
			user.ID = publicText(st)(user.ID)
			if st.Landing != nil {
				return landingUserLinks(st.Landing, user), nil
			}
			return userLink(st.Server, user), nil
		}
	}
	return "", errors.New("user does not exist")
}

func (a *App) NodeList(ctx context.Context) ([]NodeSummary, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	return nodeSummaries(st), nil
}

func (a *App) NodeAdd(ctx context.Context, node state.NodeConfig, primary bool) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		st.Client.Nodes = append(st.Client.Nodes, node)
		if primary || len(st.Client.Nodes) == 1 {
			st.Client.PrimaryTag = node.Tag
		}
		return nil
	})
}

func (a *App) NodeImport(ctx context.Context, tag, uri string, primary, noDoH bool, sniOverride string) error {
	node, err := parseNode(tag, uri, noDoH, sniOverride)
	if err != nil {
		return err
	}
	return a.NodeAdd(ctx, node, primary)
}

func (a *App) NodeUse(ctx context.Context, tag string) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		if nodeIndex(st.Client, tag) < 0 {
			return errors.New("node does not exist")
		}
		st.Client.PrimaryTag = tag
		return nil
	})
}

func nodeIndex(client *state.ClientConfig, tag string) int {
	return slices.IndexFunc(client.Nodes, func(node state.NodeConfig) bool { return node.Tag == tag })
}

func (a *App) NodeRename(ctx context.Context, oldTag, newTag string) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		return RenameClientNode(st.Client, oldTag, newTag)
	})
}

func RenameClientNode(c *state.ClientConfig, oldTag, newTag string) error {
	i := nodeIndex(c, oldTag)
	if i < 0 {
		return errors.New("node does not exist")
	}
	if newTag == "" || newTag == oldTag || newTag == "direct" || newTag == "proxy" || newTag == "block" ||
		nodeIndex(c, newTag) >= 0 || (c.Routing != nil && slices.ContainsFunc(c.Routing.Groups, func(group state.PolicyGroup) bool {
		return group.Tag == newTag
	})) {
		return errors.New("new node tag is empty, unchanged, reserved, or already in use")
	}
	c.Nodes[i].Tag = newTag
	if c.PrimaryTag == oldTag {
		c.PrimaryTag = newTag
	}
	replaceNodeReferences(c.Routing, oldTag, newTag)
	return nil
}

func (a *App) NodeDel(ctx context.Context, tag, replacement string) error {
	return a.deleteNode(ctx, tag, replacement, false)
}

func (a *App) NodeDelAuto(ctx context.Context, tag, replacement string) error {
	return a.deleteNode(ctx, tag, replacement, true)
}

func (a *App) deleteNode(ctx context.Context, tag, replacement string, autoReplace bool) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		return DeleteClientNode(st.Client, tag, replacement, autoReplace)
	})
}

func DeleteClientNode(c *state.ClientConfig, tag, replacement string, autoReplace bool) error {
	i := nodeIndex(c, tag)
	if i < 0 {
		return errors.New("node does not exist")
	}
	if replacement != "" && (replacement == tag || nodeIndex(c, replacement) < 0) {
		return errors.New("replacement node does not exist or is being deleted")
	}
	if c.PrimaryTag == tag && len(c.Nodes) > 1 && replacement == "" {
		if !autoReplace {
			return errors.New("deleting the primary node requires a replacement")
		}
		if i == 0 {
			replacement = c.Nodes[1].Tag
		} else {
			replacement = c.Nodes[0].Tag
		}
	}
	c.Nodes = slices.Delete(c.Nodes, i, i+1)
	if c.PrimaryTag == tag {
		c.PrimaryTag = replacement
	}
	if replacement != "" {
		replaceNodeReferences(c.Routing, tag, replacement)
	}
	return nil
}

func replaceNodeReferences(cfg *state.RoutingConfig, tag, replacement string) {
	if cfg == nil {
		return
	}
	for i := range cfg.Groups {
		members := cfg.Groups[i].Nodes
		for j := range members {
			if members[j] == tag {
				members[j] = replacement
			}
		}
		cfg.Groups[i].Nodes = unique(members)
	}
	for i := range cfg.Rules {
		replaceRoutingTarget(&cfg.Rules[i].Outbound, &cfg.Rules[i].Group, tag, replacement)
	}
	for i := range cfg.Presets {
		replaceRoutingTarget(&cfg.Presets[i].Outbound, &cfg.Presets[i].Group, tag, replacement)
	}
	for i := range cfg.Lan {
		replaceRoutingTarget(&cfg.Lan[i].Outbound, &cfg.Lan[i].Group, tag, replacement)
	}
}

func replaceRoutingTarget(outbound, group *string, tag, replacement string) {
	if *outbound == tag {
		*outbound = replacement
	}
	if *group == tag {
		*group = replacement
	}
}

func unique(values []string) []string {
	seen := make(map[string]bool)
	out := values[:0]
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func (a *App) NodeSpeedtest(ctx context.Context, tag string) ([]speedtest.Result, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	nodes := st.Client.Nodes
	if tag != "" {
		index := nodeIndex(st.Client, tag)
		if index < 0 {
			return nil, errors.New("node does not exist")
		}
		nodes = nodes[index : index+1]
	}
	results := speedtest.ProbeAll(ctx, nodes, speedtest.ProbeOptions{DialTCP: a.Dialer})
	redact := publicText(st)
	for i := range results {
		results[i].Tag, results[i].Host = redact(results[i].Tag), redact(results[i].Host)
	}
	return results, nil
}

func (a *App) RoutingList(ctx context.Context) (*state.RoutingConfig, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	cfg := st.Client.Routing
	if cfg == nil {
		return &state.RoutingConfig{}, nil
	}
	redact := publicText(st)
	for i := range cfg.Groups {
		g := &cfg.Groups[i]
		g.Tag, g.Strategy = redact(g.Tag), redact(g.Strategy)
		for j := range g.Nodes {
			g.Nodes[j] = redact(g.Nodes[j])
		}
	}
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		r.Outbound, r.Group = redact(r.Outbound), redact(r.Group)
		for j := range r.Source {
			r.Source[j] = redact(r.Source[j])
		}
		for j := range r.Domain {
			r.Domain[j] = redact(r.Domain[j])
		}
		for j := range r.IP {
			r.IP[j] = redact(r.IP[j])
		}
	}
	for i := range cfg.Presets {
		r := &cfg.Presets[i]
		r.Name, r.Outbound, r.Group = redact(r.Name), redact(r.Outbound), redact(r.Group)
	}
	for i := range cfg.Lan {
		r := &cfg.Lan[i]
		r.Name, r.Outbound, r.Group = redact(r.Name), redact(r.Outbound), redact(r.Group)
		for j := range r.Source {
			r.Source[j] = redact(r.Source[j])
		}
	}
	return cfg, nil
}

func (a *App) routingEdit(ctx context.Context, edit func(*state.RoutingConfig) error) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		if st.Client.Routing == nil {
			st.Client.Routing = &state.RoutingConfig{}
		}
		return edit(st.Client.Routing)
	})
}

func (a *App) RoutingGroupAdd(ctx context.Context, group state.PolicyGroup) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		cfg.Groups = append(cfg.Groups, group)
		return nil
	})
}

func (a *App) RoutingGroupUpdate(ctx context.Context, group state.PolicyGroup) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		i := slices.IndexFunc(cfg.Groups, func(g state.PolicyGroup) bool { return g.Tag == group.Tag })
		if i < 0 {
			return errors.New("routing group does not exist")
		}
		cfg.Groups[i] = group
		return nil
	})
}

func (a *App) RoutingGroupDel(ctx context.Context, tag string) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		i := slices.IndexFunc(cfg.Groups, func(group state.PolicyGroup) bool { return group.Tag == tag })
		if i < 0 {
			return errors.New("routing group does not exist")
		}
		for j, rule := range cfg.Rules {
			if rule.Group == tag || rule.Outbound == tag {
				return fmt.Errorf("routing group is referenced by rule %d", j+1)
			}
		}
		for j, rule := range cfg.Presets {
			if rule.Group == tag || rule.Outbound == tag {
				return fmt.Errorf("routing group is referenced by preset %d", j+1)
			}
		}
		for j, rule := range cfg.Lan {
			if rule.Group == tag || rule.Outbound == tag {
				return fmt.Errorf("routing group is referenced by LAN rule %d", j+1)
			}
		}
		cfg.Groups = slices.Delete(cfg.Groups, i, i+1)
		return nil
	})
}

func (a *App) RoutingPresetList(ctx context.Context) ([]state.PresetRule, error) {
	cfg, err := a.RoutingList(ctx)
	if err != nil {
		return nil, err
	}
	return append([]state.PresetRule{}, cfg.Presets...), nil
}

func (a *App) RoutingPresetSet(ctx context.Context, name, outbound, group string) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		rule := state.PresetRule{Name: name, Outbound: outbound, Group: group}
		i := slices.IndexFunc(cfg.Presets, func(r state.PresetRule) bool { return r.Name == name })
		if i < 0 {
			cfg.Presets = append(cfg.Presets, rule)
		} else {
			cfg.Presets[i] = rule
		}
		return nil
	})
}

func (a *App) RoutingPresetDel(ctx context.Context, name string) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		i := slices.IndexFunc(cfg.Presets, func(r state.PresetRule) bool { return r.Name == name })
		if i < 0 {
			return errors.New("routing preset is not configured")
		}
		cfg.Presets = slices.Delete(cfg.Presets, i, i+1)
		return nil
	})
}

func (a *App) RoutingLanList(ctx context.Context) ([]state.LanRule, error) {
	cfg, err := a.RoutingList(ctx)
	if err != nil {
		return nil, err
	}
	return append([]state.LanRule{}, cfg.Lan...), nil
}

func (a *App) RoutingLanAdd(ctx context.Context, name string, sources []string, outbound, group string) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		cfg.Lan = append(cfg.Lan, state.LanRule{Name: name, Source: sources, Outbound: outbound, Group: group})
		return nil
	})
}

func (a *App) RoutingLanDel(ctx context.Context, name string) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		i := slices.IndexFunc(cfg.Lan, func(r state.LanRule) bool { return r.Name == name })
		if i < 0 {
			return errors.New("routing LAN rule does not exist")
		}
		cfg.Lan = slices.Delete(cfg.Lan, i, i+1)
		return nil
	})
}

func (a *App) RoutingRuleAdd(ctx context.Context, rule state.RoutingRule) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		cfg.Rules = append(cfg.Rules, rule)
		return nil
	})
}

// RoutingRuleDel takes the one-based position printed by routing list.
func (a *App) RoutingRuleDel(ctx context.Context, index int) error {
	return a.routingEdit(ctx, func(cfg *state.RoutingConfig) error {
		if index < 1 || index > len(cfg.Rules) {
			return errors.New("routing rule number is out of range")
		}
		cfg.Rules = slices.Delete(cfg.Rules, index-1, index)
		return nil
	})
}

func (a *App) ForwardList(ctx context.Context) ([]state.ForwardRule, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	forwards, err := forwardRecords(st)
	if err != nil {
		return nil, err
	}
	redact := publicText(st)
	for i := range *forwards {
		forward := &(*forwards)[i]
		forward.Name, forward.TargetHost = redact(forward.Name), redact(forward.TargetHost)
	}
	return *forwards, nil
}

func (a *App) ForwardAdd(ctx context.Context, forward state.ForwardRule) error {
	return a.edit(ctx, func(st *state.State) error {
		forwards, err := forwardRecords(st)
		if err != nil {
			return err
		}
		if strings.TrimSpace(forward.Name) == "" || slices.ContainsFunc(*forwards, func(f state.ForwardRule) bool { return f.Name == forward.Name }) {
			return errors.New("forward name must be nonempty and unique")
		}
		*forwards = append(*forwards, forward)
		return nil
	})
}

func (a *App) ForwardDel(ctx context.Context, name string) error {
	return a.edit(ctx, func(st *state.State) error {
		forwards, err := forwardRecords(st)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(*forwards, func(f state.ForwardRule) bool { return f.Name == name })
		if i < 0 {
			return errors.New("forward does not exist")
		}
		*forwards = slices.Delete(*forwards, i, i+1)
		return nil
	})
}

func merge[T any](previous *T, update func(*T)) *T {
	if previous == nil {
		previous = new(T)
	}
	update(previous)
	return previous
}

func (a *App) WarpSet(ctx context.Context, update func(*state.WarpConfig)) error {
	return a.edit(ctx, func(st *state.State) error {
		if st.Landing != nil {
			st.Landing.Warp = merge(st.Landing.Warp, update)
			return nil
		}
		if err := serverOnly(st); err != nil {
			return err
		}
		st.Server.Warp = merge(st.Server.Warp, update)
		return nil
	})
}

func (a *App) PerfSet(ctx context.Context, update func(*state.PerfConfig)) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		st.Client.Perf = merge(st.Client.Perf, update)
		return nil
	})
}

func (a *App) adblockEdit(ctx context.Context, update func(*state.AdblockConfig) error) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		if st.Client.Adblock == nil {
			st.Client.Adblock = &state.AdblockConfig{}
		}
		return update(st.Client.Adblock)
	})
}

func (a *App) AdblockSet(ctx context.Context, enabled bool) error {
	return a.adblockEdit(ctx, func(config *state.AdblockConfig) error {
		config.Enabled = enabled
		return nil
	})
}

func (a *App) AdblockAllow(ctx context.Context, domain string, add bool) error {
	return a.adblockDomain(ctx, domain, true, add)
}

func (a *App) AdblockBlock(ctx context.Context, domain string, add bool) error {
	return a.adblockDomain(ctx, domain, false, add)
}

func (a *App) adblockDomain(ctx context.Context, domain string, allow, add bool) error {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	equal := func(value string) bool { return strings.EqualFold(strings.TrimSuffix(value, "."), domain) }
	return a.adblockEdit(ctx, func(config *state.AdblockConfig) error {
		list, other := &config.Allow, config.Block
		if !allow {
			list, other = &config.Block, config.Allow
		}
		index := slices.IndexFunc(*list, equal)
		if add {
			if domain == "" || index >= 0 || slices.ContainsFunc(other, equal) {
				return errors.New("domain is empty or already exists in an adblock list")
			}
			*list = append(*list, domain)
		} else {
			if index < 0 {
				return errors.New("domain does not exist in the selected adblock list")
			}
			*list = slices.Delete(*list, index, index+1)
		}
		return nil
	})
}

func (a *App) IPv6Set(ctx context.Context, enabled bool) error {
	return a.edit(ctx, func(st *state.State) error { st.IPv6 = enabled; return nil })
}

func (a *App) DDNSSet(ctx context.Context, update func(*state.DDNSConfig)) error {
	return a.edit(ctx, func(st *state.State) error {
		st.DDNS = merge(st.DDNS, update)
		if st.DDNS.Enabled && (st.DDNS.TokenFile == "" || !st.DDNS.IPv4 && !st.DDNS.IPv6) {
			return errors.New("enabled DDNS requires a token file and at least one address family")
		}
		return nil
	})
}

func (a *App) DDNSRun(ctx context.Context, force bool) (bool, error) {
	st, err := a.load()
	if err != nil {
		return false, err
	}
	return a.DDNS.Run(ctx, st.DDNS, ddns.CachePath(a.Txn.StatePath), force)
}

func (a *App) AutoUpdateSet(ctx context.Context, update func(*state.AutoUpdateConfig)) error {
	return a.edit(ctx, func(st *state.State) error {
		st.AutoUpdate = merge(st.AutoUpdate, update)
		return nil
	})
}

func (a *App) UISet(ctx context.Context, update func(*state.UIConfig)) error {
	deployment := *a
	return deployment.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		st.UI = merge(st.UI, update)
		if st.UI.Enabled {
			if st.UI.Port == 0 {
				st.UI.Port = 8080
			}
			if st.UI.Listen == "" {
				st.UI.Listen = "127.0.0.1"
			}
		}
		if st.UI.Enabled && st.UI.TLS {
			targets, err := deployment.ensureUISelfSignedTargets(st)
			deployment.reapplyUI = len(targets) != 0
			return st, targets, err
		}
		return st, nil, nil
	}, true)
}

func (a *App) ensureUISelfSignedTargets(st *state.State) ([]txn.Target, error) {
	cfg := state.CertConfig{}
	if st.UI != nil && st.UI.Enabled && st.UI.TLS {
		if active := st.ActiveCertificate(); active != nil {
			cfg = *active
		}
	}
	chainPath, keyPath := a.certPaths(cfg)
	_, chainErr := os.Lstat(chainPath)
	_, keyErr := os.Lstat(keyPath)
	if chainErr == nil && keyErr == nil {
		return nil, nil
	}
	if !errors.Is(chainErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, errors.New("cannot create self-signed TLS certificate: existing pair is incomplete or inaccessible")
	}
	var ips []net.IP
	if st.UI != nil {
		if ip := net.ParseIP(st.UI.Listen); ip != nil && !ip.IsUnspecified() {
			ips = append(ips, ip)
		}
	}
	ips = append(ips, cert.LocalInterfaceIPs()...)
	chain, key, err := cert.GenerateSelfSigned(ips, nil)
	if err != nil {
		return nil, errors.New("cannot generate self-signed TLS certificate")
	}
	return []txn.Target{{Path: chainPath, Content: chain, Mode: 0644},
		{Path: keyPath, Content: key, Mode: 0600}}, nil
}

type CertImportRequest struct {
	CertPath string
	KeyPath  string
	ZipPath  string
}

func readCertificateImport(req CertImportRequest) ([]byte, []byte, error) {
	switch {
	case req.ZipPath != "" && req.CertPath == "" && req.KeyPath == "":
		return cert.ReadZip(req.ZipPath)
	case req.ZipPath == "" && req.CertPath != "" && req.KeyPath != "":
		return cert.ReadPair(req.CertPath, req.KeyPath)
	default:
		return nil, nil, errors.New("provide a certificate ZIP or a certificate and key PEM pair")
	}
}

func (a *App) CertImport(ctx context.Context, req CertImportRequest) error {
	chain, key, err := readCertificateImport(req)
	if err != nil {
		return err
	}
	deployment := *a
	return deployment.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		cfg, err := certConfig(st)
		if err != nil {
			if st.Role != "client" {
				return nil, nil, err
			}
			cfg = &state.CertConfig{}
			if st.UI != nil && st.UI.Enabled {
				st.UI.TLS = true
			}
		}
		cfg.CertFile, cfg.KeyFile = deployment.certPaths(*cfg)
		deployment.reapplyUI = st.UI != nil && st.UI.Enabled && st.UI.TLS
		mode := os.FileMode(0600)
		if st.Role == "client" || st.Landing != nil || st.Relay != nil {
			mode = 0644
		}
		return st, []txn.Target{{Path: cfg.CertFile, Content: chain, Mode: mode},
			{Path: cfg.KeyFile, Content: key, Mode: 0600}}, nil
	}, true)
}

func certConfig(st *state.State) (*state.CertConfig, error) {
	if cfg := st.ActiveCertificate(); cfg != nil {
		return cfg, nil
	}
	return nil, errors.New("role has no active TLS certificate configuration")
}

func (a *App) certPaths(cfg state.CertConfig) (string, string) {
	dir := filepath.Join(a.options().EtcDir, "ssl")
	if cfg.CertFile == "" {
		cfg.CertFile = filepath.Join(dir, "fullchain.pem")
	}
	if cfg.KeyFile == "" {
		cfg.KeyFile = filepath.Join(dir, "privkey.pem")
	}
	return cfg.CertFile, cfg.KeyFile
}

func (a *App) CertExport(ctx context.Context, outZip string) error {
	st, err := a.load()
	if err != nil {
		return err
	}
	cfg, err := certConfig(st)
	if err != nil {
		return err
	}
	chain, key := a.certPaths(*cfg)
	if err := cert.ExportZip(chain, key, outZip); err != nil {
		return errors.New("cannot export configured certificate pair")
	}
	return nil
}

func (a *App) syncPath() string {
	return filepath.Join(a.options().EtcDir, "cert-sync.tsv")
}

func (a *App) CertSyncList(ctx context.Context) ([]cert.SyncTarget, error) {
	targets, err := cert.ReadTargets(a.syncPath())
	if err != nil {
		return nil, errors.New("cannot read certificate sync targets")
	}
	redact := publicText(nil)
	if st, err := a.load(); err == nil {
		redact = publicText(st)
	}
	for i := range targets {
		targets[i].Name, targets[i].Target = redact(targets[i].Name), redact(targets[i].Target)
	}
	return targets, nil
}

func (a *App) syncEdit(ctx context.Context, edit func([]cert.SyncTarget) ([]cert.SyncTarget, error)) error {
	return a.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		targets, err := cert.ReadTargets(a.syncPath())
		if err != nil {
			return nil, nil, errors.New("cannot read certificate sync targets")
		}
		targets, err = edit(targets)
		if err != nil {
			return nil, nil, err
		}
		data, err := cert.EncodeTargets(targets)
		if err != nil {
			return nil, nil, err
		}
		return st, []txn.Target{{Path: a.syncPath(), Content: data, Mode: 0600}}, nil
	}, false)
}

func (a *App) CertSyncAdd(ctx context.Context, target cert.SyncTarget) error {
	return a.syncEdit(ctx, func(targets []cert.SyncTarget) ([]cert.SyncTarget, error) {
		return append(targets, target), nil
	})
}

func (a *App) CertSyncDel(ctx context.Context, name string) error {
	return a.syncEdit(ctx, func(targets []cert.SyncTarget) ([]cert.SyncTarget, error) {
		i := slices.IndexFunc(targets, func(t cert.SyncTarget) bool { return t.Name == name })
		if i < 0 {
			return nil, errors.New("certificate sync target does not exist")
		}
		return slices.Delete(targets, i, i+1), nil
	})
}

type CertSyncResult struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
}

func (a *App) CertSyncRun(ctx context.Context, name string) ([]CertSyncResult, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	cfg, err := certConfig(st)
	if err != nil {
		return nil, err
	}
	targets, err := cert.ReadTargets(a.syncPath())
	if err != nil {
		return nil, errors.New("cannot read certificate sync targets")
	}
	if name != "" {
		targets = slices.DeleteFunc(targets, func(t cert.SyncTarget) bool { return t.Name != name })
		if len(targets) == 0 {
			return nil, errors.New("certificate sync target does not exist")
		}
	}
	chain, key := a.certPaths(*cfg)
	result := make([]CertSyncResult, 0, len(targets))
	redact := publicText(st)
	failed := 0
	for _, item := range cert.PushTargets(ctx, chain, key, targets, a.SSHExec) {
		result = append(result, CertSyncResult{Name: redact(item.Target.Name), OK: item.Err == nil})
		if item.Err != nil {
			failed++
		}
	}
	if failed > 0 {
		return result, fmt.Errorf("certificate sync failed for %d targets", failed)
	}
	return result, nil
}
