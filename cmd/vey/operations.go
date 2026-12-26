package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"github.com/stuinx/vey/internal/app"
	"github.com/stuinx/vey/internal/backup"
	"github.com/stuinx/vey/internal/kernel"
	"github.com/stuinx/vey/internal/speedtest"
)

func wgCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vey wg status|enable|disable|peer")
	}
	switch args[0] {
	case "status", "disable":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		if args[0] == "status" {
			return printResult(out, a.WGStatus, ctx)
		}
		return a.WGDisable(ctx)
	case "enable":
		flags := commandFlags(out, "vey wg enable")
		var req app.WGEnableRequest
		flags.StringVar(&req.Endpoint, "endpoint", "", "public endpoint host")
		flags.IntVar(&req.ListenPort, "listen-port", 51820, "local UDP port")
		flags.IntVar(&req.PublicPort, "public-port", 51820, "public UDP port")
		flags.StringVar(&req.Subnet, "subnet", "172.16.66.1/24", "server IPv4 address with subnet prefix")
		flags.IntVar(&req.MTU, "mtu", 1420, "interface MTU")
		flags.StringVar(&req.Interface, "iface", "wg0", "interface name")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return a.WGEnable(ctx, req)
	case "peer":
		return wgPeerCommand(ctx, a, out, args[1:])
	default:
		return errors.New("unknown WireGuard operation")
	}
}

func wgPeerCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vey wg peer list|add|del|show")
	}
	switch args[0] {
	case "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return printResult(out, a.WGPeerList, ctx)
	case "add":
		flags := commandFlags(out, "vey wg peer add <name>")
		addr := flags.String("address", "", "peer IPv4 /32")
		pub := flags.String("public-key", "", "externally managed peer public key")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 1, 1); err != nil {
			return err
		}
		return a.WGPeerAdd(ctx, values[0], *addr, *pub)
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.WGPeerDel(ctx, args[1])
	case "show":
		if err := count(args[1:], 0, 1); err != nil {
			return err
		}
		name := ""
		if len(args) == 2 {
			name = args[1]
		}
		config, err := a.WGPeerShow(ctx, name)
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, config)
		return err
	default:
		return errors.New("unknown WireGuard peer operation")
	}
}

func hostsCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vey hosts list|add <domain> <ip>|del <domain>")
	}
	switch args[0] {
	case "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return printResult(out, a.HostsList, ctx)
	case "add":
		if err := count(args[1:], 2, 2); err != nil {
			return err
		}
		return a.HostsAdd(ctx, args[1], args[2])
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.HostsDel(ctx, args[1])
	default:
		return errors.New("unknown hosts operation")
	}
}

func backupCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	dir := filepath.Dir(a.Txn.StatePath)
	if len(args) == 0 {
		return errors.New("usage: vey backup create|restore")
	}
	switch args[0] {
	case "create":
		flags := commandFlags(out, "vey backup create")
		file := flags.String("out", "/tmp/vey-backup.zip", "output archive")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return backup.Create(dir, *file)
	case "restore":
		flags := commandFlags(out, "vey backup restore")
		file := flags.String("file", "", "backup archive")
		noApply := flags.Bool("no-apply", false, "restore files without applying configuration")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if *file == "" {
			return errors.New("backup restore requires --file")
		}
		if err := backup.Restore(*file, dir); err != nil {
			return err
		}
		if !*noApply {
			return a.Apply(ctx)
		}
		return nil
	default:
		return errors.New("unknown backup operation")
	}
}

func wanIPCommand(ctx context.Context, out io.Writer, args []string) error {
	flags := commandFlags(out, "vey wanip")
	var opts speedtest.WanIPOptions
	asJSON := flags.Bool("json", false, "output JSON")
	flags.StringVar(&opts.DirectURL, "direct-url", "", "direct IP probe URL")
	flags.StringVar(&opts.ProxyURL, "proxy-url", "", "proxied IP probe URL")
	flags.StringVar(&opts.Socks, "socks", "", "SOCKS5 host:port")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	res := speedtest.CheckWanIP(ctx, opts)
	if *asJSON {
		return json.NewEncoder(out).Encode(res)
	}
	_, err := fmt.Fprintln(out, "Direct:", res.DirectIP+res.DirectError, "\nProxy:", res.ProxyIP+res.ProxyError)
	return err
}

func bandwidthCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	flags := commandFlags(out, "vey node speedtest")
	var opts speedtest.BandwidthOptions
	bandwidth := flags.Bool("bandwidth", false, "measure SOCKS5 download bandwidth")
	flags.StringVar(&opts.URL, "url", "", "download URL")
	flags.StringVar(&opts.Socks, "socks", "", "SOCKS5 host:port")
	tags, run, err := splitFlags(flags, args)
	if !run {
		return err
	}
	if !*bandwidth {
		return errors.New("bandwidth options require --bandwidth")
	}
	if err := count(tags, 0, 1); err != nil {
		return err
	}
	tag := ""
	if len(tags) == 1 {
		tag = tags[0]
		nodes, err := a.NodeList(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(nodes, func(node app.NodeSummary) bool { return node.Tag == tag }) {
			return errors.New("node does not exist")
		}
		if opts.Socks != "" && opts.Socks != speedtest.ProbeSocksAddr {
			return errors.New("per-node bandwidth requires the local SOCKS probe")
		}
		opts.Socks, opts.SocksUser, opts.SocksPass = speedtest.ProbeSocksAddr, tag, speedtest.ProbeSocksPass
	}
	result := speedtest.MeasureBandwidth(ctx, opts)
	result.Tag = tag
	return json.NewEncoder(out).Encode(result)
}

func kernelCommand(ctx context.Context, out io.Writer, args []string) error {
	if len(args) == 1 && args[0] == "status" {
		return json.NewEncoder(out).Encode(kernel.Status())
	}
	if len(args) < 2 || args[0] != "install" {
		return errors.New("usage: vey kernel status|install <zabbly|xanmod> --yes")
	}
	flags := commandFlags(out, "vey kernel install")
	variant := flags.String("variant", "", "XanMod CPU variant (default x64v3)")
	yes := flags.Bool("yes", false, "confirm kernel installation")
	values, run, err := splitFlags(flags, args[1:])
	if !run {
		return err
	}
	if err := count(values, 1, 1); err != nil {
		return err
	}
	if !*yes {
		return errors.New("kernel installation requires --yes")
	}
	if err := kernel.Install(ctx, values[0], *variant, nil); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Kernel installed. Reboot manually and check the active version with uname -r.")
	return err
}

func proxyCommand(ctx context.Context, a *app.App, args []string) error {
	if err := count(args, 1, 1); err != nil {
		return err
	}
	switch args[0] {
	case "stop":
		return a.ProxyStop(ctx)
	case "start":
		return a.ProxyStart(ctx)
	case "restart":
		return a.ProxyRestart(ctx)
	default:
		return errors.New("usage: vey proxy stop|start|restart")
	}
}
