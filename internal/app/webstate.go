package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/stuinx/vey/internal/state"
)

type FwdStatus struct {
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	Transport  string `json:"transport,omitempty"`
	Domain     string `json:"domain,omitempty"`
	PublicPort int    `json:"publicPort,omitempty"`
	Users      int    `json:"users"`
}

func (a *App) FwdStatus(_ context.Context) (map[string]FwdStatus, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	if err := clientOnly(st); err != nil {
		return nil, err
	}
	mask := publicText(st)
	result := map[string]FwdStatus{"fwd0": {}, "fwd1": {}}
	for which, cfg := range map[string]*state.FwdConfig{"fwd0": st.Client.Fwd0, "fwd1": st.Client.Fwd1} {
		if cfg == nil {
			continue
		}
		transport := cfg.Transport
		if transport == "" {
			transport = "xhttp"
		}
		result[which] = FwdStatus{Configured: true, Enabled: cfg.Enabled, Transport: transport,
			Domain: mask(cfg.Domain), PublicPort: cfg.PublicPort, Users: len(cfg.Users)}
	}
	return result, nil
}

func (a *App) WGToggle(ctx context.Context, enabled bool, endpoint string) error {
	if !enabled {
		return a.WGDisable(ctx)
	}
	if endpoint != "" {
		st, err := a.load()
		if err != nil {
			return err
		}
		if err := clientOnly(st); err != nil {
			return err
		}
		if st.Client.WireGuard == nil || st.Client.WireGuard.EndpointHost == "" {
			return a.WGEnable(ctx, WGEnableRequest{Endpoint: endpoint})
		}
	}
	return a.wgEdit(ctx, func(cfg *state.WireGuardConfig) error {
		if cfg.EndpointHost == "" {
			return errors.New("WireGuard endpoint has not been configured")
		}
		cfg.Enabled = true
		return nil
	})
}

func jsonObject(value any) (map[string]any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	err = dec.Decode(&result)
	return result, err
}

func visitJSON(value any, mask func(string) string) any {
	switch v := value.(type) {
	case string:
		return mask(v)
	case []any:
		for i, item := range v {
			v[i] = visitJSON(item, mask)
		}
	case map[string]any:
		for key, item := range v {
			v[key] = visitJSON(item, mask)
		}
	}
	return value
}

// WebSnapshot contains configuration, with credentials represented by placeholders.
func (a *App) WebSnapshot() ([]byte, error) {
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	value, err := jsonObject(st.Redact())
	if err != nil {
		return nil, err
	}
	return json.Marshal(visitJSON(value, publicText(st)))
}

// Match credentials by record identity so reordering or deleting peers and users
// cannot copy credentials onto an unrelated record.
func rehydrateSnapshot(value, old any, mask func(string) string) any {
	switch v := value.(type) {
	case map[string]any:
		prior, _ := old.(map[string]any)
		for key, item := range v {
			switch key {
			case "uuid", "privateKey", "presharedKey", "token", "passwordHash":
				if item == "***" {
					if saved, ok := prior[key].(string); ok && saved != "" {
						v[key] = saved
					}
				}
			default:
				v[key] = rehydrateSnapshot(item, prior[key], mask)
			}
		}
	case []any:
		prior, _ := old.([]any)
		for i, item := range v {
			if record, ok := item.(map[string]any); ok {
				var match any
				for _, key := range []string{"id", "tag", "name"} {
					id, ok := record[key].(string)
					if !ok || id == "" || strings.Contains(id, "***") {
						continue
					}
					for _, p := range prior {
						if m, ok := p.(map[string]any); ok && m[key] == id {
							match = m
							break
						}
					}
					break
				}
				v[i] = rehydrateSnapshot(item, match, mask)
			} else if i < len(prior) {
				v[i] = rehydrateSnapshot(item, prior[i], mask)
			}
		}
	case string:
		if prior, ok := old.(string); ok && strings.Contains(v, "***") && mask(prior) == v {
			return prior
		}
	}
	return value
}

func (a *App) RestoreWebSnapshot(ctx context.Context, data []byte) error {
	var snapshot state.State
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("invalid configuration snapshot")
	}
	return a.edit(ctx, func(current *state.State) error {
		if snapshot.Role != current.Role {
			return errors.New("snapshot role differs from current deployment")
		}
		next, err := jsonObject(snapshot)
		if err != nil {
			return err
		}
		prior, err := jsonObject(current)
		if err != nil {
			return err
		}
		delete(next, "ui")
		rehydrated, err := json.Marshal(rehydrateSnapshot(next, prior, publicText(current)))
		if err != nil {
			return err
		}
		if strings.Contains(string(rehydrated), "***") {
			return errors.New("snapshot needs credentials that are not present on this deployment")
		}
		var restored state.State
		if err := json.Unmarshal(rehydrated, &restored); err != nil {
			return err
		}
		// The HTTP listener and its authentication are managed separately from a snapshot.
		restored.UI = current.UI
		*current = restored
		return nil
	})
}
