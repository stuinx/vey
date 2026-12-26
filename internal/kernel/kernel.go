package kernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

type Runner func(ctx context.Context, command string, args ...string) error

type Options struct {
	OSReleasePath string
	Arch          string
	Detect        func(context.Context) (virtualization string, container bool, err error)
}

type Info struct {
	Kernel         string `json:"kernel"`
	Distro         string `json:"distro"`
	Codename       string `json:"codename"`
	Arch           string `json:"arch"`
	Virtualization string `json:"virtualization"`
	Container      bool   `json:"container"`
	DetectionKnown bool   `json:"detectionKnown"`
}

func Status() Info { return (Options{}).Status(context.Background()) }

func (opts Options) Status(ctx context.Context) Info {
	info := Info{Arch: opts.Arch}
	if info.Arch == "" {
		info.Arch = runtime.GOARCH
	}
	if version, err := exec.CommandContext(ctx, "uname", "-r").Output(); err == nil {
		info.Kernel = strings.TrimSpace(string(version))
	}
	if opts.OSReleasePath == "" {
		opts.OSReleasePath = "/etc/os-release"
	}
	if data, err := os.ReadFile(opts.OSReleasePath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			key, value, _ := strings.Cut(line, "=")
			switch key {
			case "ID":
				info.Distro = strings.Trim(strings.TrimSpace(value), "\"'")
			case "VERSION_CODENAME":
				info.Codename = strings.Trim(strings.TrimSpace(value), "\"'")
			}
		}
	}
	detect := opts.Detect
	if detect == nil {
		detect = detectVirtualization
	}
	var err error
	info.Virtualization, info.Container, err = detect(ctx)
	info.DetectionKnown = err == nil
	return info
}

func detectVirtualization(ctx context.Context) (string, bool, error) {
	for _, mode := range []string{"--container", "--vm"} {
		out, err := exec.CommandContext(ctx, "systemd-detect-virt", mode).Output()
		kind := strings.TrimSpace(string(out))
		if err == nil && kind != "" && kind != "none" {
			return kind, mode == "--container", nil
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || kind != "none" {
			return "", false, errors.New("cannot detect virtualization")
		}
	}
	return "none", false, nil
}

var codenamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func Install(ctx context.Context, kind, variant string, runner Runner) error {
	return (Options{}).Install(ctx, kind, variant, runner)
}

func (opts Options) Install(ctx context.Context, kind, variant string, runner Runner) error {
	info := opts.Status(ctx)
	if info.Distro != "debian" || !info.DetectionKnown || info.Container ||
		info.Virtualization == "none" || info.Virtualization == "" {
		return errors.New("kernel installation requires a detected Debian VM outside containers")
	}
	if !codenamePattern.MatchString(info.Codename) {
		return errors.New("cannot determine the Debian release codename")
	}
	var keyURL, keyName, sourceName, source, pkg string
	switch kind {
	case "zabbly":
		if (info.Arch != "amd64" && info.Arch != "arm64") || variant != "" {
			return errors.New("Zabbly requires amd64 or arm64 and takes no variant")
		}
		keyURL, keyName = "https://pkgs.zabbly.com/key.asc", "zabbly.asc"
		sourceName, pkg = "zabbly-kernel-stable.sources", "linux-zabbly"
		source = fmt.Sprintf("Types: deb\nURIs: https://pkgs.zabbly.com/kernel/stable\nSuites: %s\nComponents: main\nArchitectures: %s\nSigned-By: /etc/apt/keyrings/%s\n", info.Codename, info.Arch, keyName)
	case "xanmod":
		if info.Arch != "amd64" {
			return errors.New("XanMod requires amd64")
		}
		if variant == "" {
			variant = "x64v3"
		}
		switch variant {
		case "x64v1", "x64v2", "x64v3", "x64v4":
		default:
			return errors.New("invalid XanMod variant")
		}
		keyURL, keyName = "https://dl.xanmod.org/archive.key", "xanmod-archive-keyring.gpg"
		sourceName, pkg = "xanmod-release.list", "linux-xanmod-"+variant
		source = "deb [arch=amd64 signed-by=/etc/apt/keyrings/" + keyName + "] https://deb.xanmod.org releases main\n"
	default:
		return errors.New("unknown kernel distribution")
	}
	if runner == nil {
		runner = func(ctx context.Context, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			return cmd.Run()
		}
	}
	work, err := os.MkdirTemp("", "vey-kernel-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	key, downloaded, repo := filepath.Join(work, "key"), filepath.Join(work, "download"), filepath.Join(work, "repo")
	if err := os.WriteFile(repo, []byte(source), 0600); err != nil {
		return err
	}
	if err := runner(ctx, "curl", "--fail", "--silent", "--show-error", "--location",
		"--proto", "=https", "--proto-redir", "=https", "--max-time", "60", "--output", downloaded, keyURL); err != nil {
		return fmt.Errorf("fetch kernel signing key: %w", err)
	}
	if kind == "xanmod" {
		if err := runner(ctx, "gpg", "--no-options", "--batch", "--homedir", work, "--dearmor", "--output", key, downloaded); err != nil {
			return fmt.Errorf("convert XanMod signing key: %w", err)
		}
	} else {
		key = downloaded
	}
	infoKey, err := os.Stat(key)
	if err != nil || !infoKey.Mode().IsRegular() || infoKey.Size() == 0 {
		return errors.New("kernel signing key download is empty or missing")
	}
	for _, step := range [][]string{
		{"install", "-D", "-m", "0644", key, "/etc/apt/keyrings/" + keyName},
		{"install", "-D", "-m", "0644", repo, "/etc/apt/sources.list.d/" + sourceName},
		{"apt-get", "update"}, {"apt-get", "install", "-y", pkg},
	} {
		if err := runner(ctx, step[0], step[1:]...); err != nil {
			return fmt.Errorf("kernel installation step %s failed: %w", step[0], err)
		}
	}
	return nil
}
