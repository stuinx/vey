package app

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/stuinx/vey/internal/state"
	"github.com/stuinx/vey/internal/txn"
)

type WGEnableRequest struct {
	Endpoint               string
	ListenPort, PublicPort int
	Subnet                 string
	MTU                    int
	Interface              string
}

type WGPeerInfo struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	PublicKey string `json:"publicKey"`
}

type WGInfo struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface"`
	Endpoint   string `json:"endpoint"`
	ListenPort int    `json:"listenPort"`
	PublicPort int    `json:"publicPort"`
	Subnet     string `json:"subnet"`
	MTU        int    `json:"mtu"`
	PublicKey  string `json:"publicKey"`
	Peers      int    `json:"peers"`
}

var wgName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func wgPublic(private string) (string, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(private)
	if err != nil {
		return "", errors.New("invalid WireGuard private key")
	}
	k, err := ecdh.X25519().NewPrivateKey(decoded)
	if err != nil {
		return "", errors.New("invalid WireGuard private key")
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func (a *App) wgGenerate() (string, string, error) {
	var private, public string
	if a.KeyGen != nil {
		var err error
		private, public, err = a.KeyGen()
		if err != nil {
			return "", "", errors.New("WireGuard key generation failed")
		}
	} else {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", "", errors.New("WireGuard key generation failed")
		}
		raw[0] &= 248
		raw[31] = raw[31]&127 | 64
		private = base64.StdEncoding.EncodeToString(raw[:])
	}
	derived, err := wgPublic(private)
	if err != nil || (public != "" && public != derived) {
		return "", "", errors.New("invalid generated WireGuard key pair")
	}
	return private, derived, nil
}

func wgReadKey(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", errors.New("WireGuard key must be a 0600 regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 512))
	if err != nil || len(data) == 512 {
		return "", errors.New("cannot read WireGuard key")
	}
	key := strings.TrimSpace(string(data))
	if _, err := wgPublic(key); err != nil {
		return "", err
	}
	return key, nil
}

func (a *App) WGEnable(ctx context.Context, req WGEnableRequest) error {
	if req.Endpoint == "" {
		return errors.New("WireGuard endpoint is required")
	}
	if req.ListenPort == 0 {
		req.ListenPort = 51820
	}
	if req.PublicPort == 0 {
		req.PublicPort = 51820
	}
	if req.Subnet == "" {
		req.Subnet = "172.16.66.1/24"
	}
	if req.Interface == "" {
		req.Interface = "wg0"
	}
	if req.MTU == 0 {
		req.MTU = 1420
	}
	subnet, err := netip.ParsePrefix(req.Subnet)
	if err != nil || !subnet.Addr().Is4() || subnet.Bits() > 30 || !wgUsable(subnet, subnet.Addr()) {
		return errors.New("WireGuard subnet must specify a usable IPv4 server address and prefix")
	}
	return a.change(ctx, func(st *state.State) (*state.State, []txn.Target, error) {
		if st == nil {
			return nil, nil, errors.New("state is not initialized")
		}
		if err := clientOnly(st); err != nil {
			return nil, nil, err
		}
		wg := st.Client.WireGuard
		if wg == nil {
			wg = &state.WireGuardConfig{}
		} else if wg.Enabled {
			previous := wg.Interface
			if previous == "" {
				previous = "wg0"
			}
			if previous != req.Interface {
				return nil, nil, errors.New("disable WireGuard before changing its interface")
			}
		}
		for _, peer := range wg.Peers {
			addr, err := netip.ParsePrefix(peer.Address)
			if err != nil || !wgUsable(subnet, addr.Addr()) || addr.Addr() == subnet.Addr() {
				return nil, nil, errors.New("existing peer address is incompatible with the WireGuard subnet")
			}
		}
		path := wg.PrivateKeyFile
		if path == "" {
			path = filepath.Join(a.options().EtcDir, "wg", "server.key")
		}
		private, readErr := wgReadKey(path)
		var targets []txn.Target
		if errors.Is(readErr, os.ErrNotExist) && (wg.PrivateKeyFile == "" || wg.PrivateKey != "") {
			private = wg.PrivateKey
			if private == "" {
				private, _, err = a.wgGenerate()
				if err != nil {
					return nil, nil, err
				}
			}
			targets = append(targets, txn.Target{Path: path, Content: []byte(private + "\n"), Mode: 0600})
		} else if readErr != nil {
			return nil, nil, errors.New("cannot open existing WireGuard 0600 private key")
		}
		public, err := wgPublic(private)
		if err != nil {
			return nil, nil, err
		}
		*wg = state.WireGuardConfig{Enabled: true, Interface: req.Interface, EndpointHost: req.Endpoint,
			ListenPort: req.ListenPort, PublicPort: req.PublicPort, SubnetCIDR: subnet.String(), MTU: req.MTU,
			PrivateKeyFile: path, PublicKey: public, Peers: wg.Peers}
		st.Client.WireGuard = wg
		return st, targets, nil
	}, true)
}

func wgUsable(subnet netip.Prefix, addr netip.Addr) bool {
	return addr.Is4() && subnet.Contains(addr) && addr != subnet.Masked().Addr() && subnet.Contains(addr.Next())
}

func (a *App) wgEdit(ctx context.Context, edit func(*state.WireGuardConfig) error) error {
	return a.edit(ctx, func(st *state.State) error {
		if err := clientOnly(st); err != nil {
			return err
		}
		if st.Client.WireGuard == nil {
			return errors.New("WireGuard is not configured")
		}
		return edit(st.Client.WireGuard)
	})
}

func (a *App) WGDisable(ctx context.Context) error {
	return a.wgEdit(ctx, func(wg *state.WireGuardConfig) error { wg.Enabled = false; return nil })
}

func (a *App) WGStatus(_ context.Context) (WGInfo, error) {
	st, err := a.load()
	if err != nil {
		return WGInfo{}, err
	}
	if err := clientOnly(st); err != nil {
		return WGInfo{}, err
	}
	wg := st.Client.WireGuard
	if wg == nil {
		return WGInfo{}, nil
	}
	mask := publicText(st)
	return WGInfo{Enabled: wg.Enabled, Interface: mask(wg.Interface), Endpoint: mask(wg.EndpointHost), ListenPort: wg.ListenPort,
		PublicPort: wg.PublicPort, Subnet: wg.SubnetCIDR, MTU: wg.MTU, PublicKey: mask(wg.PublicKey), Peers: len(wg.Peers)}, nil
}

func (a *App) WGPeerList(_ context.Context) ([]WGPeerInfo, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	result := []WGPeerInfo{}
	if wg := st.Client.WireGuard; wg != nil {
		mask := publicText(st)
		for _, peer := range wg.Peers {
			result = append(result, WGPeerInfo{Name: mask(peer.Name), Address: peer.Address, PublicKey: mask(peer.PublicKey)})
		}
	}
	return result, nil
}

func (a *App) WGPeerAdd(ctx context.Context, name, address, public string) error {
	if !wgName.MatchString(name) {
		return errors.New("invalid WireGuard peer name")
	}
	return a.wgEdit(ctx, func(wg *state.WireGuardConfig) error {
		if !wg.Enabled {
			return errors.New("WireGuard is disabled")
		}
		subnet, err := netip.ParsePrefix(wg.SubnetCIDR)
		if err != nil || !subnet.Addr().Is4() {
			return errors.New("WireGuard requires an IPv4 peer subnet")
		}
		taken := map[netip.Addr]bool{subnet.Addr(): true}
		for _, peer := range wg.Peers {
			if peer.Name == name {
				return errors.New("WireGuard peer name already exists")
			}
			if p, err := netip.ParsePrefix(peer.Address); err == nil {
				taken[p.Addr()] = true
			}
		}
		var addr netip.Addr
		if address != "" {
			p, err := netip.ParsePrefix(address)
			if err != nil || p.Bits() != 32 {
				return errors.New("WireGuard peer address must be IPv4 /32")
			}
			addr = p.Addr()
		} else {
			addr = subnet.Masked().Addr().Next()
			for taken[addr] {
				addr = addr.Next()
			}
		}
		if !wgUsable(subnet, addr) || taken[addr] {
			return errors.New("WireGuard peer address is unavailable")
		}
		var private string
		if public == "" {
			private, public, err = a.wgGenerate()
			if err != nil {
				return err
			}
		} else if decoded, err := base64.StdEncoding.Strict().DecodeString(public); err != nil || len(decoded) != 32 {
			return errors.New("invalid WireGuard peer public key")
		}
		if public == wg.PublicKey || slices.ContainsFunc(wg.Peers, func(p state.WGPeer) bool { return p.PublicKey == public }) {
			return errors.New("WireGuard public key already in use")
		}
		wg.Peers = append(wg.Peers, state.WGPeer{Name: name, Address: netip.PrefixFrom(addr, 32).String(), PublicKey: public, PrivateKey: private})
		return nil
	})
}

func (a *App) WGPeerDel(ctx context.Context, name string) error {
	return a.wgEdit(ctx, func(wg *state.WireGuardConfig) error {
		i := slices.IndexFunc(wg.Peers, func(p state.WGPeer) bool { return p.Name == name })
		if i < 0 {
			return errors.New("WireGuard peer does not exist")
		}
		wg.Peers = slices.Delete(wg.Peers, i, i+1)
		return nil
	})
}

func (a *App) WGPeerShow(_ context.Context, name string) (string, error) {
	st, err := a.load()
	if err != nil {
		return "", err
	}
	if err := clientOnly(st); err != nil {
		return "", err
	}
	wg := st.Client.WireGuard
	if wg == nil || !wg.Enabled {
		return "", errors.New("WireGuard is not enabled")
	}
	i := slices.IndexFunc(wg.Peers, func(p state.WGPeer) bool { return name == "" || p.Name == name })
	if i < 0 {
		return "", errors.New("WireGuard peer does not exist")
	}
	p := wg.Peers[i]
	private := p.PrivateKey
	if private == "" && p.PrivateKeyFile != "" {
		private, err = wgReadKey(p.PrivateKeyFile)
		if err != nil {
			return "", errors.New("cannot read WireGuard peer private key")
		}
	}
	if private == "" {
		return "", errors.New("peer uses an externally managed private key")
	}
	if derived, err := wgPublic(private); err != nil || derived != p.PublicKey {
		return "", errors.New("WireGuard peer private key does not match")
	}
	public := wg.PublicKey
	if public == "" {
		key := wg.PrivateKey
		if key == "" {
			key, err = wgReadKey(wg.PrivateKeyFile)
			if err != nil {
				return "", errors.New("cannot read WireGuard server key")
			}
		}
		public, err = wgPublic(key)
		if err != nil {
			return "", err
		}
	}
	if raw, err := base64.StdEncoding.Strict().DecodeString(public); err != nil || len(raw) != 32 {
		return "", errors.New("invalid WireGuard server public key")
	}
	if p.PresharedKey != "" {
		if raw, err := base64.StdEncoding.Strict().DecodeString(p.PresharedKey); err != nil || len(raw) != 32 {
			return "", errors.New("invalid WireGuard preshared key")
		}
	}
	subnet, err := netip.ParsePrefix(wg.SubnetCIDR)
	if err != nil || p.Address == "" || wg.EndpointHost == "" {
		return "", errors.New("incomplete WireGuard peer configuration")
	}
	port := wg.PublicPort
	if port == 0 {
		port = wg.ListenPort
	}
	config := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n", private, p.Address, subnet.Addr())
	if wg.MTU != 0 {
		config += fmt.Sprintf("MTU = %d\n", wg.MTU)
	}
	config += fmt.Sprintf("\n[Peer]\nPublicKey = %s\n", public)
	if p.PresharedKey != "" {
		config += "PresharedKey = " + p.PresharedKey + "\n"
	}
	config += fmt.Sprintf("Endpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", net.JoinHostPort(wg.EndpointHost, strconv.Itoa(port)))
	return config, nil
}
