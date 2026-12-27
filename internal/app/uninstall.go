package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/stuinx/vey/internal/render"
)

// Uninstall removes the deployment, leaving the CLI and installed packages available for reinstallation.
func (a *App) Uninstall(ctx context.Context, keepSSL bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	opts := a.options()
	defaults := render.DefaultOptions()
	if opts.RunDir == "" {
		opts.RunDir = defaults.RunDir
	}
	for _, path := range []string{opts.EtcDir, opts.RunDir} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return errors.New("uninstall requires clean absolute deployment paths")
		}
	}

	var errs []error
	remove := func(path string) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	removeTree := func(path string) {
		if err := os.RemoveAll(path); err != nil {
			errs = append(errs, err)
		}
	}

	unitDir := opts.SystemdDir
	if opts.InitSystem == "openrc" {
		unitDir = opts.OpenRCDir
	}
	units, err := managedFiles(unitDir, "vey-", "")
	if err != nil {
		errs = append(errs, err)
	}
	if a.Runner != nil {
		// Timers must be stopped before their services.
		for _, timer := range []bool{true, false} {
			for _, name := range units {
				if strings.HasSuffix(name, ".timer") != timer {
					continue
				}
				if opts.InitSystem != "openrc" && !timer && !strings.HasSuffix(name, ".service") {
					continue
				}
				unit := name
				if opts.InitSystem == "openrc" {
					unit += ".service"
				}
				for _, action := range []func(context.Context, string) error{a.Runner.Stop, a.Runner.Disable} {
					if err := action(ctx, unit); err != nil && !errors.Is(err, os.ErrNotExist) {
						errs = append(errs, fmt.Errorf("stop or disable %s: %w", unit, err))
					}
				}
			}
		}
	}
	nft := opts.NFTPath
	if nft == "" {
		nft = "nft"
	}
	if path, err := exec.LookPath(nft); err == nil {
		for _, table := range []string{"vey", "vey_relay"} {
			_ = exec.CommandContext(ctx, path, "delete", "table", "inet", table).Run()
		}
	}
	for _, unit := range units {
		remove(filepath.Join(unitDir, unit))
	}

	nginx := opts.NginxConfPath
	var nginxPaths []string
	if nginx == "" || nginx == defaults.NginxConfPath || nginx == "/etc/nginx/http.d/nginx-vey.conf" {
		nginxPaths = []string{defaults.NginxConfPath, "/etc/nginx/http.d/nginx-vey.conf"}
	} else {
		nginxPaths = []string{nginx}
	}
	for _, path := range nginxPaths {
		remove(path)
		remove(filepath.Join(filepath.Dir(path), "nginx-vey-proxy.conf"))
	}

	unbound := opts.UnboundConfPath
	if unbound == "" {
		unbound = defaults.UnboundConfPath
	}
	remove(unbound)
	legacyUnbound := filepath.Join(filepath.Dir(unbound), "vey.conf")
	if legacyUnbound != unbound {
		remove(legacyUnbound)
	}
	unboundDefault := opts.UnboundDefaultPath
	if unboundDefault == "" {
		unboundDefault = defaults.UnboundDefaultPath
	}
	if managed, err := managedUnboundDefault(unboundDefault); err != nil {
		errs = append(errs, err)
	} else if managed {
		remove(unboundDefault)
	}

	sysctl := opts.SysctlDir
	if sysctl == "" {
		sysctl = defaults.SysctlDir
	}
	files, err := managedFiles(sysctl, "99-vey-", ".conf")
	if err != nil {
		errs = append(errs, err)
	}
	for _, name := range files {
		remove(filepath.Join(sysctl, name))
	}
	remove(filepath.Join(sysctl, "99-zz-vey-boot.conf"))
	removeTree(opts.RunDir)
	if keepSSL {
		info, err := os.Lstat(opts.EtcDir)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			errs = append(errs, err)
		case !info.IsDir():
			errs = append(errs, errors.New("cannot preserve SSL in a deployment path that is not a directory"))
		default:
			entries, err := os.ReadDir(opts.EtcDir)
			if err != nil {
				errs = append(errs, err)
			}
			for _, entry := range entries {
				if entry.Name() != "ssl" {
					removeTree(filepath.Join(opts.EtcDir, entry.Name()))
				}
			}
		}
	} else {
		removeTree(opts.EtcDir)
	}

	if a.Runner != nil {
		if opts.InitSystem != "openrc" {
			errs = append(errs, a.Runner.DaemonReload(ctx))
		}
		if reload, ok := a.Runner.(interface {
			Reload(context.Context, string) error
		}); ok {
			active, err := a.Runner.IsActive(ctx, "nginx.service")
			if err == nil && active {
				errs = append(errs, reload.Reload(ctx, "nginx.service"))
			}
		}
	}
	return errors.Join(errs...)
}

func managedFiles(dir, prefix, suffix string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			names = append(names, name)
		}
	}
	return names, nil
}

func managedUnboundDefault(path string) (bool, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false, err
	}
	const marker = "# Managed by vey"
	data := make([]byte, len(marker))
	_, err = io.ReadFull(file, data)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false, nil
	}
	return err == nil && string(data) == marker, err
}
