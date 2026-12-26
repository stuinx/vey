package render

import (
	"errors"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

func RenderLanding(st *state.State, opts Options) ([]txn.Target, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	if st.Role != "landing" {
		return nil, errors.New("landing renderer requires role landing")
	}
	opts, err := opts.defaults()
	if err != nil {
		return nil, err
	}
	l := st.Landing
	chain, key, err := certificatePaths(opts.EtcDir, l.Cert)
	if err != nil {
		return nil, err
	}
	inbound := func(tag, transport string, port int) object {
		stream := tlsStream(transport, chain, key)
		if transport == "xhttp" {
			stream["xhttpSettings"] = object{"path": l.Path}
			stream["tlsSettings"].(object)["alpn"] = []string{"h2", "http/1.1"}
		}
		return object{"tag": tag, "listen": listenAddress(st.IPv6), "port": port, "protocol": "vless",
			"settings": object{"decryption": "none", "clients": vlessUsers(l.Users)}, "streamSettings": stream}
	}
	inbounds := []object{inbound("landing-xhttp", "xhttp", l.EffectiveListenPort())}
	tags := []string{"landing-xhttp"}
	if l.TCPPort != 0 {
		inbounds = append(inbounds, inbound("landing-tcp", "raw", l.TCPPort))
		tags = append(tags, "landing-tcp")
	}
	config := object{"log": object{"loglevel": "none", "access": "none"}, "inbounds": inbounds,
		"outbounds": []object{{"tag": "direct", "protocol": "freedom"}}}
	if w := l.Warp; w != nil && w.Enabled {
		outbound, err := warpOutbound(w)
		if err != nil {
			return nil, err
		}
		config["outbounds"] = append(config["outbounds"].([]object), outbound)
		config["routing"] = object{"rules": []object{{"type": "field", "inboundTag": tags, "outboundTag": "warp"}}}
	}
	path := opts.EtcDir + "/xray-landing.json"
	xray, err := xrayFile(path, config)
	if err != nil {
		return nil, err
	}
	scheduled, err := opts.scheduled(st)
	if err != nil {
		return nil, err
	}
	return append([]txn.Target{xray, file(opts.SysctlDir+"/99-vey-bbr.conf", bbr), opts.standaloneXray(path)}, scheduled...), nil
}

func tlsStream(transport, chain, key string) object {
	return object{"network": transport, "security": "tls", "tlsSettings": object{
		"minVersion": "1.2", "certificates": []object{{"certificateFile": chain, "keyFile": key}},
	}}
}

func (opts Options) standaloneXray(path string) txn.Target {
	if opts.isOpenRC() {
		return opts.openrcService("xray", opts.XrayPath, "run -config "+path, "", "", true)
	}
	return opts.service("xray", "", xrayQuiet+"ExecStart="+opts.XrayPath+" run -config "+path+"\nRestart=on-failure\n")
}
