package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"strconv"

	"github.com/stuinx/vey/internal/app"
)

func roleCertFlags(flags *flag.FlagSet, req *app.CertImportRequest) {
	flags.StringVar(&req.CertPath, "cert", "", "TLS certificate chain")
	flags.StringVar(&req.KeyPath, "key", "", "TLS private key")
	flags.StringVar(&req.ZipPath, "cert-zip", "", "certificate and key ZIP")
}

func installLanding(ctx context.Context, a *app.App, flags *flag.FlagSet, ipv6 *bool, args []string) error {
	var req app.InstallLandingRequest
	l := &req.Config
	flags.StringVar(&l.Domain, "domain", "", "TLS domain")
	flags.IntVar(&l.ListenPort, "listen-port", 443, "XHTTP listener port")
	flags.IntVar(&l.PublicPort, "public-port", 0, "public XHTTP port")
	flags.IntVar(&l.TCPPort, "tcp-port", 0, "additional raw TCP TLS port")
	flags.StringVar(&l.ConnectHost, "connect-host", "", "alternate connection host")
	flags.IntVar(&l.ConnectPort, "connect-port", 0, "alternate XHTTP connection port")
	flags.StringVar(&l.Path, "path", "/xhttp", "XHTTP path")
	flags.StringVar(&req.User, "user", "main", "initial user ID")
	flags.StringVar(&req.UUID, "uuid", "", "initial user UUID")
	roleCertFlags(flags, &req.Certificate)
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	if req.Certificate == (app.CertImportRequest{}) {
		return errors.New("landing installation requires a certificate PEM pair or ZIP")
	}
	req.IPv6 = *ipv6
	return a.InstallLanding(ctx, req)
}

func landingCommand(ctx context.Context, a *app.App, args []string) error {
	if len(args) == 1 && args[0] == "tcp-disable" {
		return a.LandingTCPSet(ctx, 0)
	}
	if len(args) == 2 && args[0] == "tcp-enable" {
		port, err := strconv.Atoi(args[1])
		if err != nil || port < 1 || port > 65535 {
			return errors.New("invalid landing TCP port")
		}
		return a.LandingTCPSet(ctx, port)
	}
	return errors.New("usage: vey landing tcp-enable <port>|tcp-disable")
}

func rproxyServerCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	switch args[0] {
	case "enable":
		flags := commandFlags(out, "vey rproxy enable (relay)")
		var req app.RproxyServerEnableRequest
		endpoint := flags.String("endpoint", "", "public host:listener port")
		flags.IntVar(&req.ListenPort, "listen-port", 0, "tunnel listener port")
		flags.IntVar(&req.PublicPort, "public-port", 0, "public tunnel port")
		flags.StringVar(&req.UUID, "uuid", "", "pairing UUID")
		flags.StringVar(&req.Security, "security", "tls", "tls or none")
		roleCertFlags(flags, &req.Certificate)
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if *endpoint != "" {
			if req.ListenPort != 0 {
				return errors.New("--endpoint and --listen-port are mutually exclusive")
			}
			host, port, err := net.SplitHostPort(*endpoint)
			if err != nil || host == "" {
				return errors.New("invalid RproxyS endpoint")
			}
			req.ListenPort, err = strconv.Atoi(port)
			if err != nil {
				return errors.New("invalid RproxyS endpoint port")
			}
			req.Domain = host
		}
		if req.ListenPort < 1 || req.ListenPort > 65535 {
			return errors.New("RproxyS requires a valid --endpoint or --listen-port")
		}
		return a.RproxyServerEnable(ctx, req)
	case "disable", "list", "show":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		switch args[0] {
		case "disable":
			return a.RproxyServerDisable(ctx)
		case "show":
			return printResult(out, a.RproxyServerShow, ctx)
		default:
			return printResult(out, a.RproxyServerList, ctx)
		}
	case "add":
		flags := commandFlags(out, "vey rproxy add <name> <ext_port>")
		proto := flags.String("proto", "tcp", "tcp, udp, or tcp,udp")
		tag := flags.String("tag", "", "mapping tag")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 2, 2); err != nil {
			return err
		}
		port, err := strconv.Atoi(values[1])
		if err != nil {
			return errors.New("invalid RproxyS mapping port")
		}
		return a.RproxyServerAdd(ctx, values[0], port, *proto, *tag)
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.RproxyServerDel(ctx, args[1])
	default:
		return errors.New("usage: vey rproxy enable|disable|show|list|add|del")
	}
}
