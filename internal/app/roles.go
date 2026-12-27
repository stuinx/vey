package app

import (
	"context"
	"errors"
	"path/filepath"
	"slices"

	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

type InstallLandingRequest struct {
	Config      state.LandingConfig
	IPv6        bool
	User, UUID  string
	Certificate CertImportRequest
}

type InstallRelayRequest struct {
	Config      state.RelayConfig
	IPv6        bool
	Certificate CertImportRequest
}

func (a *App) InstallLanding(ctx context.Context, req InstallLandingRequest) error {
	c := req.Config
	if c.Path == "" {
		c.Path = "/xhttp"
	}
	if len(c.Users) == 0 || req.User != "" || req.UUID != "" {
		if req.User == "" {
			req.User = "main"
		}
		if req.UUID == "" {
			var err error
			req.UUID, err = randomUUID()
			if err != nil {
				return err
			}
		}
		c.Users = append(c.Users, state.User{ID: req.User, UUID: req.UUID})
	}
	if req.Certificate == (CertImportRequest{}) && c.Cert.CertFile != "" && c.Cert.KeyFile != "" {
		dstChain, dstKey := a.certPaths(state.CertConfig{})
		if filepath.Clean(c.Cert.CertFile) != filepath.Clean(dstChain) || filepath.Clean(c.Cert.KeyFile) != filepath.Clean(dstKey) {
			req.Certificate = CertImportRequest{CertPath: c.Cert.CertFile, KeyPath: c.Cert.KeyFile}
		}
	}
	candidate := &state.State{SchemaVersion: 2, Role: "landing", IPv6: req.IPv6, Landing: &c}
	return a.installDeployment(ctx, candidate, func() ([]txn.Target, error) {
		return a.installRoleCertificate(&c.Cert, "", req.Certificate)
	})
}

func (a *App) InstallRelay(ctx context.Context, req InstallRelayRequest) error {
	candidate := &state.State{SchemaVersion: 2, Role: "relay", IPv6: req.IPv6, Relay: &req.Config}
	if r := req.Config.RproxyS; r != nil && r.Enabled {
		config := *r
		req.Config.RproxyS = &config
		if config.UUID == "" {
			var err error
			config.UUID, err = randomUUID()
			if err != nil {
				return err
			}
		}
		if config.EffectiveSecurity() == "tls" {
			return a.installDeployment(ctx, candidate, func() ([]txn.Target, error) {
				return a.installRoleCertificate(&config.Cert, "rproxy-", req.Certificate)
			})
		}
	}
	if req.Certificate != (CertImportRequest{}) {
		return errors.New("certificate import requires enabled RproxyS with TLS")
	}
	return a.install(ctx, candidate)
}

func (a *App) LandingTCPSet(ctx context.Context, port int) error {
	return a.edit(ctx, func(st *state.State) error {
		if st.Landing == nil {
			return errors.New("operation requires the landing role")
		}
		st.Landing.TCPPort = port
		return nil
	})
}

func (a *App) installRoleCertificate(cfg *state.CertConfig, prefix string, req CertImportRequest) ([]txn.Target, error) {
	spec := req.CertPath != "" || req.KeyPath != "" || req.ZipPath != ""
	if !spec {
		cfg.CertFile, cfg.KeyFile = a.certPaths(*cfg)
		_, err := cert.Inspect(cfg.CertFile, cfg.KeyFile)
		return nil, err
	}
	chain, key, err := readCertificateImport(req)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(a.options().EtcDir, "ssl")
	cfg.CertFile, cfg.KeyFile = filepath.Join(dir, prefix+"fullchain.pem"), filepath.Join(dir, prefix+"privkey.pem")
	return []txn.Target{{Path: cfg.CertFile, Content: chain, Mode: 0644},
		{Path: cfg.KeyFile, Content: key, Mode: 0600}}, nil
}

func (a *App) DeploymentRole() (string, error) {
	st, err := a.load()
	if err != nil {
		return "", err
	}
	return st.Role, nil
}

type RproxyServerEnableRequest struct {
	Domain                 string
	ListenPort, PublicPort int
	UUID, Security         string
	Certificate            CertImportRequest
}

type RproxyServerStatus struct {
	Enabled    bool                        `json:"enabled"`
	Domain     string                      `json:"domain,omitempty"`
	ListenPort int                         `json:"listenPort,omitempty"`
	PublicPort int                         `json:"publicPort,omitempty"`
	Security   string                      `json:"security,omitempty"`
	Mappings   []state.RproxyServerMapping `json:"mappings"`
}

func rproxyServerSlot(st *state.State) (**state.RproxyServerConfig, error) {
	if st == nil {
		return nil, errors.New("operation requires the server, relay, or client role")
	}
	if st.Relay != nil {
		return &st.Relay.RproxyS, nil
	}
	if st.Server != nil {
		return &st.Server.RproxyS, nil
	}
	if st.Client != nil {
		return &st.Client.RproxyS, nil
	}
	return nil, errors.New("operation requires the server, relay, or client role")
}

func (a *App) RproxyServerEnable(ctx context.Context, req RproxyServerEnableRequest) error {
	return a.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		slot, err := rproxyServerSlot(st)
		if err != nil {
			return nil, nil, err
		}
		r := *slot
		if r == nil {
			r = &state.RproxyServerConfig{}
		}
		if req.UUID != "" {
			r.UUID = req.UUID
		}
		if r.UUID == "" {
			r.UUID, err = randomUUID()
			if err != nil {
				return nil, nil, err
			}
		}
		if req.Domain != "" {
			r.Domain = req.Domain
		}
		r.Enabled, r.ListenPort, r.PublicPort, r.Security = true, req.ListenPort, req.PublicPort, req.Security
		if r.PublicPort == 0 {
			r.PublicPort = r.ListenPort
		}
		*slot = r
		if err := st.Validate(); err != nil {
			return nil, nil, err
		}
		if st.Relay != nil {
			if err := a.ensureRuntime(ctx, st); err != nil {
				return nil, nil, err
			}
		}
		if r.EffectiveSecurity() == "tls" {
			noImport := req.Certificate == (CertImportRequest{})
			if noImport && st.Server != nil && st.Server.Cert.CertFile != "" && st.Server.Cert.KeyFile != "" {
				r.Cert.CertFile, r.Cert.KeyFile = st.Server.Cert.CertFile, st.Server.Cert.KeyFile
				return st, nil, nil
			}
			targets, err := a.installRoleCertificate(&r.Cert, "rproxy-", req.Certificate)
			return st, targets, err
		}
		if req.Certificate != (CertImportRequest{}) {
			return nil, nil, errors.New("certificate flags require TLS")
		}
		return st, nil, nil
	}, true)
}

func (a *App) RproxyServerList(_ context.Context) (RproxyServerStatus, error) {
	st, err := a.load()
	if err != nil {
		return RproxyServerStatus{}, err
	}
	slot, err := rproxyServerSlot(st)
	if err != nil {
		return RproxyServerStatus{}, err
	}
	result := RproxyServerStatus{Mappings: []state.RproxyServerMapping{}}
	if r := *slot; r != nil {
		mask := publicText(st)
		result.Enabled, result.Domain, result.Security = r.Enabled, mask(r.Domain), r.EffectiveSecurity()
		result.ListenPort, result.PublicPort = r.ListenPort, r.PublicPort
		for _, m := range r.Mappings {
			m.Name, m.Tag = mask(m.Name), mask(m.Tag)
			result.Mappings = append(result.Mappings, m)
		}
	}
	return result, nil
}

func (a *App) RproxyServerShow(ctx context.Context) (RproxyServerStatus, error) {
	info, err := a.RproxyServerList(ctx)
	if err == nil && !info.Enabled {
		return info, errors.New("RproxyS is disabled")
	}
	return info, err
}

func (a *App) rproxyServerEdit(ctx context.Context, edit func(*state.RproxyServerConfig) error) error {
	return a.edit(ctx, func(st *state.State) error {
		slot, err := rproxyServerSlot(st)
		if err != nil {
			return err
		}
		if *slot == nil {
			*slot = &state.RproxyServerConfig{}
		}
		return edit(*slot)
	})
}

func (a *App) RproxyServerDisable(ctx context.Context) error {
	return a.rproxyServerEdit(ctx, func(r *state.RproxyServerConfig) error { r.Enabled = false; return nil })
}

func (a *App) RproxyServerAdd(ctx context.Context, name string, port int, proto, tag string) error {
	if proto == "" {
		proto = "tcp"
	}
	if tag == "" {
		tag = name
	}
	return a.rproxyServerEdit(ctx, func(r *state.RproxyServerConfig) error {
		r.Mappings = append(r.Mappings, state.RproxyServerMapping{Name: name, Tag: tag, ExtPort: port, Proto: proto})
		return nil
	})
}

func (a *App) RproxyServerDel(ctx context.Context, name string) error {
	return a.rproxyServerEdit(ctx, func(r *state.RproxyServerConfig) error {
		i := slices.IndexFunc(r.Mappings, func(m state.RproxyServerMapping) bool { return m.Name == name })
		if i < 0 {
			return errors.New("relay RproxyS mapping does not exist")
		}
		r.Mappings = slices.Delete(r.Mappings, i, i+1)
		return nil
	})
}

func userRecords(st *state.State) (*[]state.User, error) {
	if st.Server != nil {
		return &st.Server.Users, nil
	}
	if st.Landing != nil {
		return &st.Landing.Users, nil
	}
	return nil, errors.New("operation requires the server or landing role")
}

func forwardRecords(st *state.State) (*[]state.ForwardRule, error) {
	if st.Server != nil {
		return &st.Server.Forwards, nil
	}
	if st.Relay != nil {
		return &st.Relay.Forwards, nil
	}
	if st.Client != nil {
		return &st.Client.Forwards, nil
	}
	return nil, errors.New("operation requires the server, relay, or client role")
}
