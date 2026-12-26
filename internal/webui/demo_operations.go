package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/stuinx/vey/internal/app"
	"github.com/stuinx/vey/internal/cert"
	"github.com/stuinx/vey/internal/kernel"
	"github.com/stuinx/vey/internal/speedtest"
	"github.com/stuinx/vey/internal/state"
)

func (d *demoStore) CertImport(_ context.Context, req app.CertImportRequest) error {
	info, err := cert.InspectZip(req.ZipPath)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Keep illustrative identity fields instead of echoing arbitrary uploaded text.
	d.cert.SelfSigned, d.cert.NotBefore, d.cert.NotAfter = info.SelfSigned, info.NotBefore, info.NotAfter
	d.report.SSLExpiry = &info.NotAfter
	return nil
}

func (d *demoStore) UISet(context.Context, func(*state.UIConfig)) error { return nil }

func (d *demoStore) editRouting(edit func(*state.RoutingConfig) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := d.routing
	cfg.Groups, cfg.Presets = slices.Clone(cfg.Groups), slices.Clone(cfg.Presets)
	cfg.Lan, cfg.Rules = slices.Clone(cfg.Lan), slices.Clone(cfg.Rules)
	if err := edit(&cfg); err != nil {
		return err
	}
	if !d.validRouting(cfg) {
		return invalidInput
	}
	d.routing = cfg
	d.report.Client.Groups = len(cfg.Groups)
	return nil
}

// Caller holds the store lock.
func (d *demoStore) validRouting(cfg state.RoutingConfig) bool {
	return validDemoClient(d.demoClient(cfg))
}

func validDemoClient(c *state.ClientConfig) bool {
	return (&state.State{SchemaVersion: 2, Role: "client", Client: c}).Validate() == nil
}

func (d *demoStore) demoClient(cfg state.RoutingConfig) *state.ClientConfig {
	c := &state.ClientConfig{LanInterface: "eth0", LanCIDR: "192.0.2.1/24", PrimaryTag: d.report.Client.PrimaryTag, Routing: &cfg}
	for _, n := range d.nodes {
		c.Nodes = append(c.Nodes, state.NodeConfig{Tag: n.Tag, Domain: n.Host, Port: n.Port, Path: "/demo", UUID: "00000000-0000-4000-8000-000000000000"})
	}
	return c
}

func (d *demoStore) NodeAdd(_ context.Context, node state.NodeConfig, primary bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.demoClient(d.routing)
	c.Nodes = append(c.Nodes, node)
	if primary || len(c.Nodes) == 1 {
		c.PrimaryTag = node.Tag
	}
	if !validDemoClient(c) {
		return invalidInput
	}
	// Retain only the same public summary as the live list.
	path := strings.ReplaceAll(node.Path, node.UUID, "***")
	if credentialShape.MatchString(path) {
		path = "***"
	}
	d.nodes = append(d.nodes, app.NodeSummary{Tag: node.Tag, Host: node.Domain, Port: node.Port,
		Protocol: node.Protocol, Transport: node.Transport, Path: path, TLS: node.TLS, DoH: node.HasDoH})
	d.setDemoPrimary(c.PrimaryTag)
	return nil
}

func (d *demoStore) NodeRename(_ context.Context, oldTag, newTag string) error {
	return d.editNodes(oldTag, newTag, false)
}

func (d *demoStore) NodeDel(_ context.Context, tag, replacement string) error {
	return d.editNodes(tag, replacement, true)
}

func (d *demoStore) editNodes(tag, replacement string, remove bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := d.routing
	cfg.Groups, cfg.Presets = slices.Clone(cfg.Groups), slices.Clone(cfg.Presets)
	cfg.Lan, cfg.Rules = slices.Clone(cfg.Lan), slices.Clone(cfg.Rules)
	for i := range cfg.Groups {
		cfg.Groups[i].Nodes = slices.Clone(cfg.Groups[i].Nodes)
	}
	c := d.demoClient(cfg)
	var err error
	if remove {
		err = app.DeleteClientNode(c, tag, replacement, true)
	} else {
		err = app.RenameClientNode(c, tag, replacement)
	}
	if err != nil || !validDemoClient(c) {
		return invalidInput
	}
	i := slices.IndexFunc(d.nodes, func(node app.NodeSummary) bool { return node.Tag == tag })
	if remove {
		d.nodes = slices.Delete(d.nodes, i, i+1)
	} else {
		d.nodes[i].Tag = replacement
	}
	d.routing = *c.Routing
	d.setDemoPrimary(c.PrimaryTag)
	return nil
}

func (d *demoStore) RoutingGroupAdd(_ context.Context, g state.PolicyGroup) error {
	return d.editRouting(func(c *state.RoutingConfig) error { c.Groups = append(c.Groups, g); return nil })
}
func (d *demoStore) RoutingGroupUpdate(_ context.Context, g state.PolicyGroup) error {
	return d.editRouting(func(c *state.RoutingConfig) error {
		i := slices.IndexFunc(c.Groups, func(item state.PolicyGroup) bool { return item.Tag == g.Tag })
		if i < 0 {
			return invalidInput
		}
		c.Groups[i] = g
		return nil
	})
}
func (d *demoStore) RoutingGroupDel(_ context.Context, tag string) error {
	return d.editRouting(func(c *state.RoutingConfig) error {
		var err error
		c.Groups, err = removeRecord(c.Groups, func(g state.PolicyGroup) bool { return g.Tag == tag })
		return err
	})
}
func (d *demoStore) RoutingPresetSet(_ context.Context, name, outbound, group string) error {
	return d.editRouting(func(c *state.RoutingConfig) error {
		rule := state.PresetRule{Name: name, Outbound: outbound, Group: group}
		i := slices.IndexFunc(c.Presets, func(p state.PresetRule) bool { return p.Name == name })
		if i < 0 {
			c.Presets = append(c.Presets, rule)
		} else {
			c.Presets[i] = rule
		}
		return nil
	})
}
func (d *demoStore) RoutingPresetDel(_ context.Context, name string) error {
	return d.editRouting(func(c *state.RoutingConfig) error {
		var err error
		c.Presets, err = removeRecord(c.Presets, func(p state.PresetRule) bool { return p.Name == name })
		return err
	})
}
func (d *demoStore) RoutingLanAdd(_ context.Context, name string, sources []string, outbound, group string) error {
	return d.editRouting(func(c *state.RoutingConfig) error {
		c.Lan = append(c.Lan, state.LanRule{Name: name, Source: sources, Outbound: outbound, Group: group})
		return nil
	})
}
func (d *demoStore) RoutingLanDel(_ context.Context, name string) error {
	return d.editRouting(func(c *state.RoutingConfig) error {
		var err error
		c.Lan, err = removeRecord(c.Lan, func(r state.LanRule) bool { return r.Name == name })
		return err
	})
}

func removeRecord[T any](list []T, match func(T) bool) ([]T, error) {
	i := slices.IndexFunc(list, match)
	if i < 0 {
		return list, invalidInput
	}
	return slices.Delete(list, i, i+1), nil
}
func demoDomain(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func (d *demoStore) HostsList(context.Context) ([]state.HostEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return nonNil(slices.Clone(d.hosts)), nil
}
func (d *demoStore) HostsAdd(_ context.Context, domain, ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	domain = demoDomain(domain)
	c := &state.ClientConfig{LanInterface: "eth0", LanCIDR: "192.0.2.1/24", Hosts: append(slices.Clone(d.hosts), state.HostEntry{Domain: domain, IP: ip})}
	if (&state.State{SchemaVersion: 2, Role: "client", Client: c}).Validate() != nil {
		return invalidInput
	}
	d.hosts = c.Hosts
	return nil
}
func (d *demoStore) HostsDel(_ context.Context, domain string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	d.hosts, err = removeRecord(d.hosts, func(h state.HostEntry) bool { return h.Domain == demoDomain(domain) })
	return err
}

func (d *demoStore) WGStatus(context.Context) (app.WGInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.wg, nil
}
func (d *demoStore) WGPeerList(context.Context) ([]app.WGPeerInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.peers), nil
}
func (d *demoStore) WGPeerAdd(_ context.Context, name, address, _ string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.wg.Enabled || slices.ContainsFunc(d.peers, func(p app.WGPeerInfo) bool { return p.Name == name }) {
		return invalidInput
	}
	used := func(a string) bool {
		return slices.ContainsFunc(d.peers, func(p app.WGPeerInfo) bool { return p.Address == a })
	}
	if address == "" {
		for i := 2; i < 255; i++ {
			candidate := fmt.Sprintf("172.16.66.%d/32", i)
			if !used(candidate) {
				address = candidate
				break
			}
		}
	}
	ip, err := netip.ParsePrefix(address)
	subnet := netip.MustParsePrefix("172.16.66.0/24")
	if err != nil || ip.Bits() != 32 || !subnet.Contains(ip.Addr()) || !subnet.Contains(ip.Addr().Next()) ||
		ip.Addr() == subnet.Addr() || ip.Addr() == netip.MustParseAddr("172.16.66.1") || used(ip.String()) {
		return invalidInput
	}
	d.peers = append(d.peers, app.WGPeerInfo{Name: name, Address: ip.String()})
	return nil
}
func (d *demoStore) WGPeerDel(_ context.Context, name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	d.peers, err = removeRecord(d.peers, func(p app.WGPeerInfo) bool { return p.Name == name })
	return err
}
func (d *demoStore) WGToggle(_ context.Context, enabled bool, _ string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wg.Enabled, d.report.Client.WireGuard = enabled, enabled
	for i, s := range d.report.Services {
		if s.Name == "WireGuard" {
			d.report.Services[i].Badge = demoBadge(enabled)
		}
	}
	return nil
}

func (d *demoStore) RproxySummary(context.Context) (rproxyView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	view := d.rproxy
	view.Mappings = nonNil(slices.Clone(view.Mappings))
	return view, nil
}
func (d *demoStore) RproxyMappingAdd(_ context.Context, m mappingRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m.Proto == "" {
		m.Proto = "tcp"
	}
	if m.Tag == "" {
		m.Tag = m.Name
	}
	if !dnsName.MatchString(m.TargetHost) {
		if ip, err := netip.ParseAddr(m.TargetHost); err != nil || ip.Zone() != "" {
			return invalidInput
		}
	}
	if !validPort(m.TargetPort) || slices.ContainsFunc(d.rproxy.Mappings, func(p mappingRequest) bool {
		return p.Name == m.Name || p.Tag == m.Tag || (p.ExtPort == m.ExtPort && (p.Proto == m.Proto || p.Proto == "tcp,udp" || m.Proto == "tcp,udp"))
	}) {
		return invalidInput
	}
	d.rproxy.Mappings = append(d.rproxy.Mappings, m)
	return nil
}
func (d *demoStore) RproxyMappingDel(_ context.Context, name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	d.rproxy.Mappings, err = removeRecord(d.rproxy.Mappings, func(m mappingRequest) bool { return m.Name == name })
	return err
}
func (d *demoStore) RproxyStop(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rproxy.Enabled, d.report.Client.RproxyC = false, false
	return nil
}
func (d *demoStore) FwdStatus(context.Context) (map[string]app.FwdStatus, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return maps.Clone(d.fwd), nil
}
func (d *demoStore) FwdSetTransport(_ context.Context, which, transport string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.fwd[which]
	v.Transport = transport
	d.fwd[which] = v
	return nil
}
func (d *demoStore) FwdDisable(_ context.Context, which string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.fwd[which]
	v.Enabled = false
	d.fwd[which] = v
	if which == "fwd0" {
		d.report.Client.Fwd0 = false
	} else {
		d.report.Client.Fwd1 = false
	}
	return nil
}
func (d *demoStore) setProxy(enabled bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, s := range d.report.Services {
		if s.Name == "Xray" || s.Name == "透明代理" {
			d.report.Services[i].Badge = app.Inactive
			if enabled {
				d.report.Services[i].Badge = app.Active
			}
		}
	}
}
func (d *demoStore) ProxyStop(context.Context) error        { d.setProxy(false); return nil }
func (d *demoStore) ProxyStart(context.Context) error       { d.setProxy(true); return nil }
func (d *demoStore) ProxyRestart(ctx context.Context) error { return d.ProxyStart(ctx) }
func (d *demoStore) RebootSystem(ctx context.Context) error { return d.ProxyStart(ctx) }
func (d *demoStore) WanIP(context.Context) (speedtest.WanIPResult, error) {
	return speedtest.WanIPResult{DirectIP: "192.0.2.24", ProxyIP: "203.0.113.56"}, nil
}
func (d *demoStore) Bandwidth(_ context.Context, tag string) (speedtest.BandwidthResult, error) {
	const size = 2 << 20
	mbps := 93.21
	if tag != "" {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !slices.ContainsFunc(d.nodes, func(node app.NodeSummary) bool { return node.Tag == tag }) {
			return speedtest.BandwidthResult{}, invalidInput
		}
		switch tag {
		case "tokyo":
			mbps = 126.84
		case "singapore":
			mbps = 98.37
		case "los-angeles":
			mbps = 64.52
		case "frankfurt":
			mbps = 42.18
		}
	}
	return speedtest.BandwidthResult{Tag: tag, Bytes: size, DurationMS: size * .008 / mbps, Mbps: mbps}, nil
}
func (d *demoStore) Kernel(context.Context) (kernel.Info, error) {
	return kernel.Info{Kernel: "6.12.57", Distro: "debian", Codename: "trixie", Arch: "amd64", Virtualization: "kvm", DetectionKnown: true}, nil
}

type demoSnapshot struct {
	Report   app.StatusReport
	Nodes    []app.NodeSummary
	Routing  state.RoutingConfig
	DNS      app.DNSOverview
	Forwards []state.ForwardRule
	Hosts    []state.HostEntry
	WG       app.WGInfo
	Peers    []app.WGPeerInfo
	Rproxy   rproxyView
	Fwd      map[string]app.FwdStatus
}

func (d *demoStore) Backup(context.Context) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, err := json.Marshal(demoSnapshot{d.report, d.nodes, d.routing, d.dns, d.forward, d.hosts, d.wg, d.peers, d.rproxy, d.fwd})
	if err != nil {
		return nil, err
	}
	return snapshotZIP(demoSnapshotName, b)
}
func (d *demoStore) Restore(_ context.Context, data []byte) error {
	body, ok, err := openSnapshot(data, demoSnapshotName)
	if err != nil || !ok || credentialShape.Match(body) {
		return invalidInput
	}
	var value demoSnapshot
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || value.Report.Role != "client" || value.Report.Client == nil || value.Fwd == nil {
		return invalidInput
	}
	for _, p := range value.Peers {
		if p.PublicKey != "" {
			return invalidInput
		}
	}
	if value.WG.PublicKey != "" {
		return invalidInput
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.report, d.nodes, d.routing, d.dns, d.forward = value.Report, value.Nodes, value.Routing, value.DNS, value.Forwards
	d.hosts, d.wg, d.peers, d.rproxy, d.fwd = value.Hosts, value.WG, value.Peers, value.Rproxy, value.Fwd
	return nil
}
