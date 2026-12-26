package render

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

// RelayEngine falls back to Xray when nft availability is unknown or a target needs DNS.
func RelayEngine(st *state.State, opts Options) string {
	switch st.Relay.Engine {
	case "xray", "nft":
		return st.Relay.Engine
	}
	if opts.RelayNFTAvailable == nil || !*opts.RelayNFTAvailable {
		return "xray"
	}
	for _, f := range st.Relay.Forwards {
		addr, err := netip.ParseAddr(f.TargetHost)
		if err != nil || (addr.Is6() && !st.IPv6) {
			return "xray"
		}
	}
	return "nft"
}

func RenderRelay(st *state.State, opts Options) ([]txn.Target, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	if st.Role != "relay" {
		return nil, errors.New("relay renderer requires role relay")
	}
	opts, err := opts.defaults()
	if err != nil {
		return nil, err
	}
	r := st.Relay
	config := object{"log": object{"loglevel": "none", "access": "none"}, "outbounds": []object{{"tag": "direct", "protocol": "freedom"}}}
	var inbounds, routes []object
	var targets []txn.Target
	sysctl := "net.ipv4.ip_forward=1\n"
	if st.IPv6 {
		sysctl += "net.ipv6.conf.all.forwarding=1\n"
	}
	sysctlPath := opts.SysctlDir + "/99-vey-relay.conf"
	targets = append(targets, file(sysctlPath, sysctl))
	if RelayEngine(st, opts) == "nft" {
		if len(r.Forwards) != 0 {
			content, err := relayNFT(r.Forwards, st.IPv6)
			if err != nil {
				return nil, err
			}
			path := opts.EtcDir + "/nft-vey-relay.conf"
			targets = append(targets, secret(path, content), opts.service("relay-nft", "", "Type=oneshot\nRemainAfterExit=yes\n"+
				"ExecStartPre="+opts.SysctlPath+" -p "+sysctlPath+"\nExecStart="+opts.NFTPath+" -f "+path+
				"\nExecStop="+opts.NFTPath+" delete table inet vey_relay\n"))
		}
	} else {
		for i, f := range r.Forwards {
			inbounds = append(inbounds, relayInbound(fmt.Sprintf("relay-forward-%d", i), st.IPv6, f.ListenPort, f.TargetHost, f.TargetPort, f.Proto))
		}
	}
	if s := r.RproxyS; s != nil && s.Enabled {
		stream := object{"network": "tcp", "security": "none"}
		if s.EffectiveSecurity() == "tls" {
			chain, key, err := certificatePaths(opts.EtcDir, s.Cert)
			if err != nil {
				return nil, err
			}
			stream = tlsStream("tcp", chain, key)
		}
		stream["sockopt"] = object{"tcpNoDelay": true, "tcpKeepAliveInterval": 15, "tcpKeepAliveIdle": 60}
		inbounds = append(inbounds, object{"tag": "rps-tunnel", "listen": listenAddress(st.IPv6),
			"port": s.ListenPort, "protocol": "vless", "streamSettings": stream,
			"settings": object{"decryption": "none", "clients": []object{{"id": s.UUID, "reverse": object{"tag": "portal"}}}}})
		for _, m := range s.Mappings {
			tag := "rps-map-" + m.Name
			inbounds = append(inbounds, relayInbound(tag, st.IPv6, m.ExtPort, "127.0.0.1", m.ExtPort, m.Proto))
			routes = append(routes, object{"type": "field", "inboundTag": []string{tag}, "outboundTag": "portal"})
		}
	}
	if len(inbounds) != 0 {
		config["inbounds"] = inbounds
		if len(routes) != 0 {
			config["routing"] = object{"rules": routes}
		}
		path := opts.EtcDir + "/xray-relay.json"
		xray, err := xrayFile(path, config)
		if err != nil {
			return nil, err
		}
		targets = append(targets, xray, opts.standaloneXray(path))
	}
	scheduled, err := opts.scheduled(st)
	if err != nil {
		return nil, err
	}
	return append(targets, scheduled...), nil
}

func relayInbound(tag string, ipv6 bool, port int, target string, targetPort int, proto string) object {
	return object{"tag": tag, "listen": listenAddress(ipv6), "port": port, "protocol": "dokodemo-door",
		"settings": object{"address": target, "port": targetPort, "network": network(proto)}}
}

func relayNFT(forwards []state.ForwardRule, ipv6 bool) (string, error) {
	var pre, post strings.Builder
	for _, f := range forwards {
		addr, err := netip.ParseAddr(f.TargetHost)
		if err != nil || (addr.Is6() && !ipv6) {
			return "", errors.New("nft relay requires literal target IPs in an enabled address family; use xray for hostnames")
		}
		family, nfproto, host := "ip", "ipv4", addr.String()
		if addr.Is6() {
			family, nfproto, host = "ip6", "ipv6", "["+host+"]"
		}
		for _, proto := range strings.Split(network(f.Proto), ",") {
			fmt.Fprintf(&pre, "        meta nfproto %s fib daddr type local %s dport %d dnat %s to %s:%d\n", nfproto, proto, f.ListenPort, family, host, f.TargetPort)
			fmt.Fprintf(&post, "        ct status dnat %s daddr %s %s dport %d ct original proto-dst %d masquerade\n",
				family, addr, proto, f.TargetPort, f.ListenPort)
		}
	}
	return "table inet vey_relay\ndelete table inet vey_relay\ntable inet vey_relay {\n" +
		"    chain prerouting {\n        type nat hook prerouting priority dstnat; policy accept;\n" + pre.String() + "    }\n" +
		"    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n" + post.String() + "    }\n}\n", nil
}
