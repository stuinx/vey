package app

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"

	"github.com/stuinx/vey/internal/state"
)

func (a *App) HostsList(ctx context.Context) ([]state.HostEntry, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	hosts := append([]state.HostEntry{}, st.Client.Hosts...)
	mask := publicText(st)
	for i := range hosts {
		hosts[i].Domain = mask(hosts[i].Domain)
	}
	return hosts, nil
}

func (a *App) HostsAdd(ctx context.Context, domain, ip string) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		st.Client.Hosts = append(st.Client.Hosts, state.HostEntry{Domain: strings.ToLower(strings.TrimSuffix(domain, ".")), IP: ip})
		return nil
	})
}

func (a *App) HostsDel(ctx context.Context, domain string) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		i := slices.IndexFunc(st.Client.Hosts, func(entry state.HostEntry) bool {
			return strings.EqualFold(strings.TrimSuffix(entry.Domain, "."), strings.TrimSuffix(domain, "."))
		})
		if i < 0 {
			return errors.New("host entry does not exist")
		}
		st.Client.Hosts = slices.Delete(st.Client.Hosts, i, i+1)
		return nil
	})
}

func (a *App) ProxyStop(ctx context.Context) error {
	if a.Runner == nil {
		return errors.New("service runner is unavailable")
	}
	if err := a.Runner.Stop(ctx, "vey-tproxy.service"); err != nil {
		return errors.New("cannot stop vey-tproxy.service")
	}
	if err := a.Runner.Stop(ctx, "vey-xray.service"); err != nil {
		return errors.New("cannot stop vey-xray.service")
	}
	return nil
}

func (a *App) ProxyStart(ctx context.Context) error { return a.Apply(ctx) }

func (a *App) ProxyRestart(ctx context.Context) error {
	if err := a.ProxyStop(ctx); err != nil {
		return err
	}
	return a.ProxyStart(ctx)
}

func (a *App) RebootSystem(ctx context.Context) error {
	reboot := a.Reboot
	if reboot == nil {
		reboot = func(ctx context.Context) error { return exec.CommandContext(ctx, "systemctl", "reboot").Run() }
	}
	if err := reboot(ctx); err != nil {
		return errors.New("system reboot request failed")
	}
	return nil
}
