package app

import (
	"context"
	"errors"
	"slices"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

type ProxyEnableRequest struct {
	Port        int
	Certificate CertImportRequest
}

type ProxyStatus struct {
	Enabled    bool                     `json:"enabled"`
	ListenPort int                      `json:"listenPort,omitempty"`
	Routes     []state.ReverseProxyRule `json:"routes"`
}

func (a *App) ProxyEnable(ctx context.Context, req ProxyEnableRequest) error {
	return a.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		p := st.Proxy
		if p == nil {
			p = &state.ReverseProxyConfig{}
		}
		p.Enabled = true
		p.ListenPort = req.Port
		st.Proxy = p
		if err := st.Validate(); err != nil {
			return nil, nil, err
		}
		noImport := req.Certificate == (CertImportRequest{})
		if noImport {
			if active := st.ActiveCertificate(); active != nil && active.CertFile != "" && active.KeyFile != "" && active != &p.Cert {
				p.Cert.CertFile, p.Cert.KeyFile = active.CertFile, active.KeyFile
				return st, nil, nil
			}
			p.Cert.CertFile, p.Cert.KeyFile = a.certPaths(p.Cert)
			return st, nil, nil
		}
		targets, err := a.installRoleCertificate(&p.Cert, "proxy-", req.Certificate)
		return st, targets, err
	}, true)
}

func (a *App) ProxyDisable(ctx context.Context) error {
	return a.edit(ctx, func(st *state.State) error {
		if st.Proxy != nil {
			st.Proxy.Enabled = false
		}
		return nil
	})
}

func (a *App) ProxyList(_ context.Context) (ProxyStatus, error) {
	st, err := a.load()
	if err != nil {
		return ProxyStatus{}, err
	}
	res := ProxyStatus{Routes: []state.ReverseProxyRule{}}
	if st.Proxy != nil {
		res.Enabled = st.Proxy.Enabled
		res.ListenPort = st.Proxy.ListenPort
		res.Routes = append(res.Routes, st.Proxy.Routes...)
	}
	return res, nil
}

func (a *App) ProxyAdd(ctx context.Context, name, domain, upstream string, insecure bool) error {
	return a.edit(ctx, func(st *state.State) error {
		if st.Proxy == nil {
			st.Proxy = &state.ReverseProxyConfig{}
		}
		st.Proxy.Routes = append(st.Proxy.Routes, state.ReverseProxyRule{
			Name: name, Domain: domain, Upstream: upstream, Insecure: insecure,
		})
		return nil
	})
}

func (a *App) ProxyDel(ctx context.Context, name string) error {
	return a.edit(ctx, func(st *state.State) error {
		if st.Proxy == nil {
			return errors.New("proxy route does not exist")
		}
		i := slices.IndexFunc(st.Proxy.Routes, func(r state.ReverseProxyRule) bool { return r.Name == name })
		if i < 0 {
			return errors.New("proxy route does not exist")
		}
		st.Proxy.Routes = slices.Delete(st.Proxy.Routes, i, i+1)
		return nil
	})
}
