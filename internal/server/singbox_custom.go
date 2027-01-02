package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	singboxConfigModeKey          = "singbox.config_mode"
	singboxAppliedUserConfigKey   = "singbox.applied_user_config"
	singboxUserConfigsRelDir      = "configs/singbox/user_configs"
	singboxLastGoodCustomRelPath  = "configs/singbox/.last_good_custom.json"
	singboxLastGoodCustomMetaPath = "configs/singbox/.last_good_custom.path"
)

func (a *App) singboxConfigMode() string {
	if a == nil || a.DB == nil {
		return "generated"
	}
	mode := strings.ToLower(strings.TrimSpace(a.setting(singboxConfigModeKey, "generated")))
	if mode == "custom" {
		return "custom"
	}
	return "generated"
}

func (a *App) setSingBoxConfigMode(mode string) {
	if strings.EqualFold(strings.TrimSpace(mode), "custom") {
		a.setSetting(singboxConfigModeKey, "custom")
		return
	}
	a.setSetting(singboxConfigModeKey, "generated")
}

func (a *App) singboxConfigModePayload() map[string]any {
	mode := a.singboxConfigMode()
	return map[string]any{
		"mode":        mode,
		"is_custom":   mode == "custom",
		"active_path": singboxActiveConfigRelPath,
		"applied":     a.setting(singboxAppliedUserConfigKey, ""),
	}
}

func (a *App) singboxCustomExtraBypassMark() int {
	if a == nil || a.singboxConfigMode() != "custom" {
		return 0
	}
	rawPath := strings.TrimSpace(a.setting(singboxAppliedUserConfigKey, ""))
	if rawPath == "" {
		rawPath = singboxActiveConfigRelPath
	}
	data, err := a.readTextFile(rawPath)
	if err != nil {
		return 0
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		return 0
	}
	route := toMap(doc["route"])
	mark := intMapValue(route, "default_mark", 0)
	if mark > 1 && mark != defaultMihomoRoutingMark {
		return mark
	}
	return 0
}

func (a *App) effectiveSingBoxSetupConfig() SetupConfig {
	cfg, ok := a.latestSetupConfig()
	if !ok {
		cfg = SetupConfig{
			Timezone:          "Asia/Shanghai",
			WebPort:           "7777",
			SelectedInterface: defaultSetupInterface(),
			MihomoCoreType:    "meta",
			EnableIPv6:        true,
			ProxyCore:         "singbox",
			MosDNSEnabled:     true,
		}
		if cfg.SelectedInterface == "" {
			cfg.SelectedInterface = "eth0"
		}
	}
	cfg.defaults()
	return cfg
}

func (a *App) buildNormalizedCustomSingBoxJSON(raw string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("parse custom sing-box config: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	cfg := a.effectiveSingBoxSetupConfig()
	if a.mihomoControllerSecret() == "" && a.DB != nil {
		a.ensureMihomoControllerSecret()
	}
	normalizeCustomSingBoxRuntimeDoc(doc, cfg, a.mihomoControllerSecret())
	normalized, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sing-box runtime config: %w", err)
	}
	return append(normalized, '\n'), nil
}

// validateSingBoxConfigBytes validates normalized JSON in a staged temp file
// inside configs/singbox/ via `sing-box check` without touching config.runtime.json.
func (a *App) validateSingBoxConfigBytes(ctx context.Context, normalized []byte) error {
	spec, err := a.Services.spec("singbox")
	if err != nil {
		return err
	}
	if _, err := os.Stat(spec.Binary); err != nil {
		return nil
	}
	dir := filepath.Dir(singboxRuntimeConfigPath(a.DataDir))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".staged-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(normalized); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, err := combinedOutputWithTimeout(ctx, 10*time.Second, spec.Binary, "check", "-D", spec.Dir, "-c", tmpPath)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("sing-box check failed: %s", msg)
	}
	return nil
}

func (a *App) saveLastGoodSingBoxCustom(rel, raw string) {
	rel = filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
	if rel == "" || strings.TrimSpace(raw) == "" {
		return
	}
	_ = a.writeTextFileDirect(singboxLastGoodCustomRelPath, raw)
	_ = a.writeTextFileDirect(singboxLastGoodCustomMetaPath, rel+"\n")
}

func (a *App) loadLastGoodSingBoxCustom(rel string) (string, bool) {
	rel = filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
	if meta, err := a.readTextFile(singboxLastGoodCustomMetaPath); err == nil && strings.TrimSpace(meta) == rel {
		if raw, err := a.readTextFile(singboxLastGoodCustomRelPath); err == nil && strings.TrimSpace(raw) != "" {
			return raw, true
		}
	}
	if rt, err := os.ReadFile(singboxRuntimeConfigPath(a.DataDir)); err == nil && len(rt) > 0 {
		var parsed map[string]any
		if json.Unmarshal(rt, &parsed) == nil && len(parsed) > 0 {
			return string(rt), true
		}
	}
	return "", false
}

// prepareSingBoxRuntimeConfig guarantees configs/singbox/config.runtime.json
// satisfies MSF's gateway contract. In generated mode it compiles from the
// effective Mihomo YAML. In custom mode it preserves the user's raw JSON file
// untouched and normalizes required ports, default_mark, and Clash API secret
// only inside config.runtime.json.
func (a *App) prepareSingBoxRuntimeConfig() error {
	cfg := a.effectiveSingBoxSetupConfig()

	if a.singboxConfigMode() != "custom" {
		_, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{
			WriteFiles:           true,
			FetchMissingRuleSets: true,
		})
		return err
	}

	userRel := strings.TrimSpace(a.setting(singboxAppliedUserConfigKey, ""))
	if userRel == "" {
		userRel = singboxActiveConfigRelPath
	}
	raw, err := a.readTextFile(userRel)
	if err != nil {
		return fmt.Errorf("read custom sing-box config %s: %w", userRel, err)
	}
	normalized, err := a.buildNormalizedCustomSingBoxJSON(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", userRel, err)
	}
	if err := os.MkdirAll(filepath.Dir(singboxRuntimeConfigPath(a.DataDir)), 0o755); err != nil {
		return err
	}
	return a.writeTextFileDirect("configs/singbox/config.runtime.json", string(normalized))
}

func normalizeCustomSingBoxRuntimeDoc(doc map[string]any, cfg SetupConfig, secret string) {
	// Ensure gateway-required inbounds exist without legacy inbound sniff fields.
	var inbounds []any
	if arr, ok := doc["inbounds"].([]any); ok {
		inbounds = make([]any, 0, len(arr))
		for _, raw := range arr {
			ib, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			delete(ib, "sniff")
			delete(ib, "sniff_override_destination")
			delete(ib, "domain_strategy")
			inbounds = append(inbounds, ib)
		}
	}

	hasPort := func(port int) bool {
		for _, raw := range inbounds {
			if ib, ok := raw.(map[string]any); ok && intMapValue(ib, "listen_port", 0) == port {
				return true
			}
		}
		return false
	}
	hasType := func(typ string) bool {
		for _, raw := range inbounds {
			if ib, ok := raw.(map[string]any); ok && strings.EqualFold(sbStr(ib["type"]), typ) {
				return true
			}
		}
		return false
	}

	if !hasPort(6666) {
		inbounds = append(inbounds, map[string]any{"type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": 6666})
	}
	if !hasPort(7891) {
		inbounds = append(inbounds, map[string]any{"type": "socks", "tag": "socks-in", "listen": "::", "listen_port": 7891})
	}
	if isTUNProxyMode(cfg.LinuxProxyMode) {
		if !hasType("tun") {
			tunAddrs := []string{"198.18.0.1/30"}
			if cfg.EnableIPv6 {
				tunAddrs = append(tunAddrs, "fdfe:dcba:9876::1/126")
			}
			inbounds = append(inbounds, map[string]any{
				"type":                  "tun",
				"tag":                   "tun-in",
				"interface_name":        "singbox",
				"mtu":                   1500,
				"address":               tunAddrs,
				"auto_route":            true,
				"strict_route":          false,
				"stack":                 "system",
				"route_address":         mihomoTunRouteAddresses(cfg),
				"route_exclude_address": mihomoTunRouteExcludeAddresses(cfg),
			})
		}
	} else {
		if !hasPort(7877) {
			inbounds = append(inbounds, map[string]any{"type": "redirect", "tag": "redir-in", "listen": "::", "listen_port": 7877})
		}
		if !hasPort(7896) {
			inbounds = append(inbounds, map[string]any{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7896})
		}
	}
	doc["inbounds"] = inbounds

	route := toMap(doc["route"])
	if route == nil {
		route = map[string]any{}
	}
	if !isTUNProxyMode(cfg.LinuxProxyMode) {
		// Prevent routing loops by normalizing missing/0/1 (tproxyMark) to 0xff (255).
		mark := intMapValue(route, "default_mark", 0)
		if mark <= 1 {
			route["default_mark"] = defaultMihomoRoutingMark
		}
	}
	doc["route"] = route

	exp := toMap(doc["experimental"])
	if exp == nil {
		exp = map[string]any{}
	}
	clashAPI := toMap(exp["clash_api"])
	if clashAPI == nil {
		clashAPI = map[string]any{}
	}
	if strings.TrimSpace(sbStr(clashAPI["external_controller"])) == "" {
		clashAPI["external_controller"] = ":9090"
	}
	if strings.TrimSpace(sbStr(clashAPI["secret"])) == "" && strings.TrimSpace(secret) != "" {
		clashAPI["secret"] = strings.TrimSpace(secret)
	}
	exp["clash_api"] = clashAPI
	doc["experimental"] = exp
}

func (a *App) loadSingBoxCompileReport() *SingBoxCompileReport {
	raw, err := a.readTextFile(singboxCompileReportRelPath)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var report SingBoxCompileReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil
	}
	return &report
}
