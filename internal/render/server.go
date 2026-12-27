package render

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

func RenderServer(st *state.State, opts Options) ([]txn.Target, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	if st.Role != "server" {
		return nil, errors.New("server renderer requires role server")
	}
	opts, err := opts.defaults()
	if err != nil {
		return nil, err
	}
	s := st.Server
	dohPath, upstream := "/dq", "127.0.0.1:5353"
	dohDisabled := st.DNS != nil && st.DNS.Mode == "none"
	useUnbound := !dohDisabled && (st.DNS == nil || st.DNS.Mode == "" || st.DNS.Mode == "unbound")
	if !dohDisabled {
		if st.DNS != nil && st.DNS.DoHPath != "" {
			dohPath = st.DNS.DoHPath
		}
		if !safeRoute.MatchString(s.Path) || !safeRoute.MatchString(dohPath) ||
			s.Path == "/" || dohPath == "/" || s.Path == dohPath || strings.HasPrefix(s.Path, dohPath+"/") {
			return nil, errors.New("server tunnel and DoH require distinct safe absolute URL paths")
		}
		for _, forward := range s.Forwards {
			if forward.ListenPort == 1053 || (useUnbound && forward.ListenPort == 5353) {
				return nil, errors.New("server forward conflicts with local DNS service")
			}
		}
		if s.RproxyS != nil && s.RproxyS.Enabled {
			if s.RproxyS.ListenPort == 1053 || (useUnbound && s.RproxyS.ListenPort == 5353) {
				return nil, errors.New("server RproxyS conflicts with local DNS service")
			}
			for _, m := range s.RproxyS.Mappings {
				if m.ExtPort == 1053 || (useUnbound && m.ExtPort == 5353) {
					return nil, errors.New("server RproxyS mapping conflicts with local DNS service")
				}
			}
		}
		if s.Port == 1053 || (useUnbound && s.Port == 5353) ||
			(st.UI != nil && st.UI.Enabled && (st.UI.Port == 1053 || (useUnbound && st.UI.Port == 5353))) {
			return nil, errors.New("server listener conflicts with local DNS service")
		}
		if !useUnbound {
			if len(st.DNS.Upstreams) == 0 {
				return nil, errors.New("dns.upstreams is required in upstream mode")
			}
			upstream, err = endpoint(st.DNS.Upstreams[0], 53)
			if err != nil {
				return nil, err
			}
		}
	} else if !safeRoute.MatchString(s.Path) || s.Path == "/" {
		return nil, errors.New("server tunnel requires a safe absolute URL path")
	}
	cert, key, err := certificatePaths(opts.EtcDir, s.Cert)
	if err != nil {
		return nil, err
	}
	socket := opts.RunDir + "/xray-xhttp.sock"
	if len(socket) > 103 {
		return nil, errors.New("Xray Unix socket path is too long")
	}

	var inbounds []object
	if dohDisabled {
		stream := tlsStream("xhttp", cert, key)
		stream["xhttpSettings"] = object{"path": s.Path}
		stream["tlsSettings"].(object)["alpn"] = []string{"h2", "http/1.1"}
		inbounds = []object{{
			"tag": "xhttp", "listen": listenAddress(st.IPv6), "port": s.Port, "protocol": "vless",
			"settings":       object{"decryption": "none", "clients": vlessUsers(s.Users)},
			"streamSettings": stream,
		}}
	} else {
		inbounds = []object{{
			"tag": "xhttp", "listen": socket + ",0666", "protocol": "vless",
			"settings":       object{"decryption": "none", "clients": vlessUsers(s.Users)},
			"streamSettings": object{"network": "xhttp", "xhttpSettings": object{"path": s.Path}},
		}}
	}
	outbounds := []object{{"tag": "direct", "protocol": "freedom"}}
	var routing []object
	if warp := s.Warp; warp != nil && warp.Enabled {
		outbound, err := warpOutbound(warp)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, outbound)
		routing = append(routing, object{"type": "field", "inboundTag": []string{"xhttp"}, "outboundTag": "warp"})
	}
	for i, forward := range s.Forwards {
		inbounds = append(inbounds, object{
			"tag": fmt.Sprintf("forward-%d", i), "listen": listenAddress(st.IPv6), "port": forward.ListenPort,
			"protocol": "dokodemo-door", "settings": object{
				"address": forward.TargetHost, "port": forward.TargetPort, "network": network(forward.Proto),
			},
		})
	}
	if r := s.RproxyS; r != nil && r.Enabled {
		stream := object{"network": "tcp", "security": "none"}
		if r.EffectiveSecurity() == "tls" {
			rChain, rKey := cert, key
			if r.Cert.CertFile != "" || r.Cert.KeyFile != "" {
				rChain, rKey, err = certificatePaths(opts.EtcDir, r.Cert)
				if err != nil {
					return nil, err
				}
			}
			stream = tlsStream("tcp", rChain, rKey)
		}
		stream["sockopt"] = object{"tcpNoDelay": true, "tcpKeepAliveInterval": 15, "tcpKeepAliveIdle": 60}
		inbounds = append(inbounds, object{"tag": "rps-tunnel", "listen": listenAddress(st.IPv6),
			"port": r.ListenPort, "protocol": "vless", "streamSettings": stream,
			"settings": object{"decryption": "none", "clients": []object{{"id": r.UUID, "reverse": object{"tag": "portal"}}}}})
		for _, m := range r.Mappings {
			tag := "rps-map-" + m.Name
			inbounds = append(inbounds, relayInbound(tag, st.IPv6, m.ExtPort, "127.0.0.1", m.ExtPort, m.Proto))
			routing = append(routing, object{"type": "field", "inboundTag": []string{tag}, "outboundTag": "portal"})
		}
	}
	config := object{"log": object{"loglevel": "none", "access": "none"}, "inbounds": inbounds, "outbounds": outbounds}
	if len(routing) != 0 {
		config["routing"] = object{"rules": routing}
	}
	xrayPath := opts.EtcDir + "/xray-server.json"
	xray, err := xrayFile(xrayPath, config)
	if err != nil {
		return nil, err
	}

	listen6 := ""
	if st.IPv6 {
		listen6 = fmt.Sprintf("    listen [::]:%d ssl;\n", s.Port)
	}
	dohLocation := ""
	if !dohDisabled {
		dohLocation = fmt.Sprintf(`    location = %s {
        access_log off;
        client_max_body_size 64k;
        proxy_pass http://127.0.0.1:1053;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
    }
`, dohPath)
	}
	nginx := fmt.Sprintf(`server {
    listen %d ssl;
%s    http2 on;
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;

    location ^~ %s {
        client_max_body_size 0;
        grpc_socket_keepalive on;
        grpc_pass grpc://unix:%s;
        grpc_set_header Host $host;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
    }
%s    location / {
        root %s;
        index index.html;
    }
}
`, s.Port, listen6, s.Domain, cert, key, s.Path, socket, dohLocation, opts.NginxSiteDir)

	runtime := ""
	startPre := ""
	if !dohDisabled {
		if name, ok := strings.CutPrefix(opts.RunDir, "/run/"); ok {
			runtime = "RuntimeDirectory=" + name + "\nRuntimeDirectoryMode=0755\n"
		}
		startPre = "checkpath -d -m 0755 " + opts.RunDir
	}
	dnsDependency := ""
	dohDepend := ""
	xraySvc := opts.service("xray", "", runtime+xrayQuiet+"ExecStart="+opts.XrayPath+" run -config "+xrayPath+"\nRestart=on-failure\n")
	if opts.isOpenRC() {
		xraySvc = opts.openrcService("xray", opts.XrayPath, "run -config "+xrayPath, "", startPre, true)
	}
	targets := []txn.Target{xray, file(opts.SysctlDir+"/99-vey-bbr.conf", bbr), xraySvc}
	if !dohDisabled {
		targets = append(targets, file(opts.NginxConfPath, nginx))
	}
	if useUnbound {
		dnsDependency = "Requires=unbound.service\nAfter=unbound.service\n"
		dohDepend = "    use unbound\n    after unbound\n"
		ipv6 := "no"
		if st.IPv6 {
			ipv6 = "yes"
		}
		targets = append(targets, file(opts.UnboundConfPath, fmt.Sprintf(`server:
    interface: 127.0.0.1
    port: 5353
    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.1/32 allow
    do-ip6: %s
    qname-minimisation: yes
    prefetch: yes
    msg-cache-size: 16m
    rrset-cache-size: 32m
`, ipv6)))
		if !opts.isOpenRC() {
			targets = append(targets, file(opts.UnboundDefaultPath,
				"# Managed by vey: unbound listens on 127.0.0.1:5353 for DoH only.\nRESOLVCONF=false\n"))
		}
	}
	if !dohDisabled {
		dohSvc := opts.service("doh-bridge", dnsDependency,
			"ExecStart="+opts.VeyPath+" doh-bridge --listen 127.0.0.1:1053 --upstream "+upstream+" --path "+dohPath+"\nRestart=on-failure\n")
		if opts.isOpenRC() {
			dohSvc = opts.openrcService("doh-bridge", opts.VeyPath,
				"doh-bridge --listen 127.0.0.1:1053 --upstream "+upstream+" --path "+dohPath, dohDepend, "", false)
		}
		targets = append(targets, dohSvc)
	}
	scheduled, err := opts.scheduled(st)
	if err != nil {
		return nil, err
	}
	return append(targets, scheduled...), nil
}

func warpOutbound(warp *state.WarpConfig) (object, error) {
	_, port, err := net.SplitHostPort(warp.Endpoint)
	n, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || n < 1 || n > 65535 || !wgKey(warp.PrivateKey) || !wgKey(warp.PublicKey) || len(warp.Address) == 0 {
		return nil, errors.New("WARP requires a valid endpoint, keys and tunnel addresses")
	}
	settings := object{"secretKey": warp.PrivateKey, "address": warp.Address,
		"peers": []object{{"endpoint": warp.Endpoint, "publicKey": warp.PublicKey, "allowedIPs": []string{"0.0.0.0/0", "::/0"}}}}
	if warp.MTU > 0 {
		settings["mtu"] = warp.MTU
	}
	if len(warp.Reserved) != 0 {
		if len(warp.Reserved) != 3 {
			return nil, errors.New("WARP reserved field requires three bytes")
		}
		for _, value := range warp.Reserved {
			if value < 0 || value > 255 {
				return nil, errors.New("WARP reserved field requires three bytes")
			}
		}
		settings["reserved"] = warp.Reserved
	}
	return object{"tag": "warp", "protocol": "wireguard", "settings": settings}, nil
}

func certificatePaths(etc string, cert state.CertConfig) (string, string, error) {
	chain, key := cert.CertFile, cert.KeyFile
	if chain == "" {
		chain = etc + "/ssl/fullchain.pem"
	}
	if key == "" {
		key = etc + "/ssl/privkey.pem"
	}
	if !validPath(chain) || !validPath(key) || chain == key {
		return "", "", errors.New("TLS certificate and key require distinct safe absolute paths")
	}
	return chain, key, nil
}
