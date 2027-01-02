package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	singboxActiveConfigRelPath  = "configs/singbox/config.json"
	singboxCompileReportRelPath = "configs/singbox/compile-report.json"
	singboxRulesRelDir          = "configs/singbox/rules"
)

// SingBoxCompileOptions controls Mihomo-to-Sing-Box compilation.
type SingBoxCompileOptions struct {
	WriteFiles             bool
	SourceMihomoYAML       string
	FetchMissingRuleSets   bool
	AllowPreviewIncomplete bool
}

// SkippedNodeWarning records an incompatible node skipped during compilation.
type SkippedNodeWarning struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

// RuleSetCompileStat records source, rule counts, and last verified timestamp for a rule-set.
type RuleSetCompileStat struct {
	Tag             string `json:"tag"`
	Source          string `json:"source"`
	RawCount        int    `json:"raw_count"`
	EffectiveCount  int    `json:"effective_count"`
	LastSucceededAt string `json:"last_succeeded_at,omitempty"`
	Error           string `json:"error,omitempty"`
}

// SingBoxCompileReport summarizes compilation fidelity and degradations.
type SingBoxCompileReport struct {
	GeneratedAt       string               `json:"generated_at"`
	SourceMode        string               `json:"source_mode"`
	SourcePath        string               `json:"source_path"`
	CanSwitch         bool                 `json:"can_switch"`
	CompiledOutbounds int                  `json:"compiled_outbounds"`
	CompiledEndpoints int                  `json:"compiled_endpoints"`
	CompiledGroups    int                  `json:"compiled_groups"`
	CompiledRuleSets  int                  `json:"compiled_rule_sets"`
	SkippedNodes      []SkippedNodeWarning `json:"skipped_nodes,omitempty"`
	DegradedGroups    []string             `json:"degraded_groups,omitempty"`
	BlockingErrors    []string             `json:"blocking_errors,omitempty"`
	RuleSets          []RuleSetCompileStat `json:"rule_sets,omitempty"`
	Warnings          []string             `json:"warnings,omitempty"`
}

// SingBoxCompileResult holds the generated Sing-Box JSON document and report.
type SingBoxCompileResult struct {
	JSON        []byte
	RuntimeJSON []byte
	Doc         map[string]any
	Report      SingBoxCompileReport
}

// CompileMihomoToSingBox compiles the active/effective Mihomo YAML configuration
// (including proxy_providers, msf_manual.yaml, PCRE-filtered groups, native
// reF1nd loadbalance/fallback groups, and rule-providers) into a Sing-Box
// v1.14+ (reF1nd) JSON config with zero legacy deprecation fields.
func (a *App) CompileMihomoToSingBox(ctx context.Context, cfg SetupConfig, opts SingBoxCompileOptions) (*SingBoxCompileResult, error) {
	cfg.defaults()
	sourceMode := a.mihomoConfigMode()
	sourcePath := mihomoActiveConfigRelPath
	rawYAML := opts.SourceMihomoYAML

	if strings.TrimSpace(rawYAML) == "" {
		if sourceMode == "custom" {
			if applied := strings.TrimSpace(a.setting(mihomoAppliedUserConfigKey, "")); applied != "" {
				if content, err := a.readTextFile(applied); err == nil && strings.TrimSpace(content) != "" {
					rawYAML = content
					sourcePath = applied
				}
			}
		}
		if strings.TrimSpace(rawYAML) == "" {
			if content, err := a.readTextFile(mihomoActiveConfigRelPath); err == nil && strings.TrimSpace(content) != "" {
				rawYAML = content
				sourcePath = mihomoActiveConfigRelPath
			} else {
				rawYAML = a.renderMihomoYAML(cfg)
				sourcePath = "generated:renderMihomoYAML"
			}
		}
	} else {
		sourcePath = "inline"
	}

	var mihomo map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &mihomo); err != nil {
		return nil, fmt.Errorf("parse source mihomo YAML: %w", err)
	}
	if mihomo == nil {
		mihomo = map[string]any{}
	}

	report := SingBoxCompileReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		SourceMode:  sourceMode,
		SourcePath:  sourcePath,
	}

	// Collect all proxy nodes (inline + providers + fallback directory scan).
	nodes := a.collectMihomoNodesForSingBox(mihomo, &report)

	// Compile individual proxy outbounds and WireGuard endpoints.
	outbounds := []any{
		map[string]any{"type": "direct", "tag": "DIRECT"},
	}
	endpoints := []any{}
	validNodeTags := map[string]bool{}
	nodeTypeByTag := map[string]string{}
	skippedNames := map[string]bool{}

	compiledNodes, compiledEndpoints, skippedMap := compileSingBoxNodes(nodes, &report)
	for _, k := range skippedMap {
		skippedNames[k] = true
	}
	for _, ep := range compiledEndpoints {
		endpoints = append(endpoints, ep)
		if tag, ok := ep["tag"].(string); ok && tag != "" {
			validNodeTags[tag] = true
			nodeTypeByTag[tag] = "wireguard"
		}
	}
	for _, ob := range compiledNodes {
		outbounds = append(outbounds, ob)
		if tag, ok := ob["tag"].(string); ok && tag != "" {
			validNodeTags[tag] = true
			nodeTypeByTag[tag], _ = ob["type"].(string)
		}
	}
	report.CompiledOutbounds = len(compiledNodes)
	report.CompiledEndpoints = len(compiledEndpoints)

	// Compile policy groups (with pure-Go regexp2 PCRE filtering and reF1nd loadbalance/fallback).
	rawGroups := toMapSlice(mihomo["proxy-groups"])
	// Collect node order per provider so `use:` references preserve provider order.
	providerNodes := a.collectMihomoProviderNodeMap(mihomo)
	compiledGroups, validGroupTags := compileSingBoxGroups(rawGroups, nodes, providerNodes, validNodeTags, nodeTypeByTag, skippedNames, &report)
	for _, g := range compiledGroups {
		outbounds = append(outbounds, g)
	}
	report.CompiledGroups = len(compiledGroups)

	// Valid target tags for routing rules.
	validTargets := map[string]bool{"DIRECT": true}
	for k := range validNodeTags {
		validTargets[k] = true
	}
	for k := range validGroupTags {
		validTargets[k] = true
	}

	// Synthesize Clash-compatible GLOBAL selector outbound if not already defined
	// so `clash_mode: global` routes through a selectable GLOBAL group.
	if !validGroupTags["GLOBAL"] && !validNodeTags["GLOBAL"] {
		globalMembers := make([]string, 0, len(compiledGroups)+len(compiledNodes)+len(compiledEndpoints)+1)
		globalSeen := map[string]bool{}
		addGlobal := func(tag string) {
			if tag == "" || globalSeen[tag] {
				return
			}
			globalSeen[tag] = true
			globalMembers = append(globalMembers, tag)
		}
		for _, g := range compiledGroups {
			if tag, ok := g["tag"].(string); ok {
				addGlobal(tag)
			}
		}
		for _, ob := range compiledNodes {
			if tag, ok := ob["tag"].(string); ok {
				addGlobal(tag)
			}
		}
		for _, ep := range compiledEndpoints {
			if tag, ok := ep["tag"].(string); ok {
				addGlobal(tag)
			}
		}
		addGlobal("DIRECT")
		globalEntry := map[string]any{
			"type":                        "selector",
			"tag":                         "GLOBAL",
			"outbounds":                   globalMembers,
			"default":                     globalMembers[0],
			"interrupt_exist_connections": false,
		}
		outbounds = append(outbounds, globalEntry)
		validTargets["GLOBAL"] = true
	}

	// Build DNS section using Sing-Box v1.12+/v1.14 typed servers.
	fakeV4 := fakeIPv4RouteCIDR(cfg.FakeIPRangeV4)
	fakeV6 := fakeIPv6RouteCIDR(cfg.FakeIPRangeV6)
	if dnsMap := toMap(mihomo["dns"]); dnsMap != nil {
		if v := strings.TrimSpace(sbStr(dnsMap["fake-ip-range"])); v != "" {
			fakeV4 = fakeIPv4RouteCIDR(v)
		}
		if v := strings.TrimSpace(sbStr(dnsMap["fake-ip-range6"])); v != "" {
			fakeV6 = fakeIPv6RouteCIDR(v)
		}
	}

	// Sing-Box owns the upper half of the shared FakeIP CIDR (e.g. 28.128.0.0/9
	// inside 28.0.0.0/8, f2b2::/19 inside f2b0::/18) so that after a hot-switch
	// from Mihomo, connections to old Mihomo-issued FakeIPs do NOT abort with
	// `router: missing fakeip record` before `sniff` + `sniff-override-destination`.
	fakeIPServer := map[string]any{
		"type":        "fakeip",
		"tag":         "dns-fakeip",
		"inet4_range": singboxUpperHalfCIDR(fakeV4),
	}
	fakeIPQueryTypes := []string{"A"}
	fakeIPCIDRs := []string{fakeV4}
	if cfg.EnableIPv6 {
		fakeIPServer["inet6_range"] = singboxUpperHalfCIDR(fakeV6)
		fakeIPQueryTypes = []string{"A", "AAAA"}
		fakeIPCIDRs = append(fakeIPCIDRs, fakeV6)
	}

	dnsRules := []any{}
	if !cfg.EnableIPv6 {
		dnsRules = append(dnsRules, map[string]any{
			"query_type": []string{"AAAA"},
			"action":     "predefined",
			"rcode":      "NOERROR",
		})
	}
	dnsRules = append(dnsRules,
		map[string]any{
			"domain_suffix": []string{".lan", ".local", ".home.arpa"},
			"server":        "dns-mosdns-local",
		},
		map[string]any{
			"clash_mode": "direct",
			"server":     "dns-mosdns-local",
		},
		map[string]any{
			"inbound":     []string{"dns-in"},
			"query_type":  fakeIPQueryTypes,
			"server":      "dns-fakeip",
			"rewrite_ttl": 5,
		},
	)

	dnsDoc := map[string]any{
		"servers": []any{
			fakeIPServer,
			map[string]any{"type": "udp", "tag": "dns-mosdns-remote", "server": "127.0.0.1", "server_port": 3333},
			map[string]any{"type": "udp", "tag": "dns-mosdns-local", "server": "127.0.0.1", "server_port": 8888},
			map[string]any{"type": "udp", "tag": "dns-mosdns-node", "server": "127.0.0.1", "server_port": 7778},
		},
		"rules":           dnsRules,
		"final":           "dns-mosdns-remote",
		"reverse_mapping": true,
	}

	// Build inbounds (zero legacy sniff/domain_strategy fields on inbounds!).
	inbounds := buildSingBoxInbounds(cfg)

	// Compile rule-providers and inline route rules.
	ruleSets, localRuleFiles := a.compileSingBoxRuleSets(ctx, mihomo, opts, &report)
	routeRules := []any{
		map[string]any{"inbound": []string{"dns-in"}, "action": "hijack-dns"},
		map[string]any{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}, "timeout": "300ms"},
		map[string]any{"ip_cidr": fakeIPCIDRs, "action": "sniff-override-destination"},
		map[string]any{"clash_mode": "direct", "outbound": "DIRECT"},
		map[string]any{"clash_mode": "global", "outbound": "GLOBAL"},
	}
	compiledRules, finalTag, autoRuleSets := a.compileSingBoxRouteRules(mihomo, validTargets, ruleSets, &report)
	routeRules = append(routeRules, compiledRules...)
	ruleSets = append(ruleSets, autoRuleSets...)
	report.CompiledRuleSets = len(ruleSets)

	upperFinal := strings.ToUpper(strings.TrimSpace(finalTag))
	switch upperFinal {
	case "REJECT":
		// Sing-Box route.final only accepts an outbound tag; express terminal
		// MATCH,REJECT explicitly as a final catch-all reject action rule.
		routeRules = append(routeRules, map[string]any{"action": "reject"})
		finalTag = "DIRECT"
	case "REJECT-DROP":
		routeRules = append(routeRules, map[string]any{"action": "reject", "method": "drop"})
		finalTag = "DIRECT"
	case "":
		if len(compiledGroups) > 0 {
			if tag, ok := compiledGroups[0]["tag"].(string); ok && tag != "" {
				finalTag = tag
			}
		}
		if finalTag == "" || !validTargets[finalTag] {
			finalTag = "DIRECT"
		}
	default:
		if !validTargets[finalTag] {
			report.BlockingErrors = append(report.BlockingErrors, fmt.Sprintf("MATCH rule targets unavailable or unsupported outbound %q", finalTag))
			finalTag = "DIRECT"
		}
	}

	report.CanSwitch = len(report.BlockingErrors) == 0
	if !opts.AllowPreviewIncomplete && len(report.BlockingErrors) > 0 {
		return nil, fmt.Errorf("sing-box compile preflight check failed: %s", strings.Join(report.BlockingErrors, "; "))
	}

	routeDoc := map[string]any{
		"default_domain_resolver": map[string]any{"server": "dns-mosdns-node"},
		"rules":                   routeRules,
		"rule_set":                ruleSets,
		"final":                   finalTag,
	}
	if isTUNProxyMode(cfg.LinuxProxyMode) {
		if iface := strings.TrimSpace(cfg.SelectedInterface); iface != "" {
			routeDoc["auto_detect_interface"] = false
			routeDoc["default_interface"] = iface
		} else {
			routeDoc["auto_detect_interface"] = true
		}
	} else {
		routeDoc["auto_detect_interface"] = false
		if iface := strings.TrimSpace(cfg.SelectedInterface); iface != "" {
			routeDoc["default_interface"] = iface
		}
		routeDoc["default_mark"] = defaultMihomoRoutingMark
	}

	controllerAddr := strings.TrimSpace(sbStr(mihomo["external-controller"]))
	if controllerAddr == "" {
		controllerAddr = ":9090"
	}
	secret := strings.TrimSpace(sbStr(mihomo["secret"]))
	if secret == "" {
		secret = a.mihomoControllerSecret()
	}
	defaultMode := strings.ToLower(strings.TrimSpace(sbStr(mihomo["mode"])))
	switch defaultMode {
	case "rule", "global", "direct":
	default:
		defaultMode = "rule"
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     mapMihomoLogLevelToSingBox(sbStr(mihomo["log-level"])),
			"timestamp": true,
		},
		"dns":       dnsDoc,
		"inbounds":  inbounds,
		"endpoints": endpoints,
		"outbounds": outbounds,
		"route":     routeDoc,
		"experimental": map[string]any{
			"urltest_unified_delay": true,
			"cache_file": map[string]any{
				"enabled":      true,
				"path":         "cache.db",
				"store_fakeip": true,
			},
			"clash_api": map[string]any{
				"external_controller": controllerAddr,
				"external_ui":         "../mihomo/ui",
				"secret":              secret,
				"default_mode":        defaultMode,
			},
		},
	}

	prettyJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sing-box config: %w", err)
	}
	prettyJSON = append(prettyJSON, '\n')

	if opts.WriteFiles {
		if err := os.MkdirAll(filepath.Join(a.DataDir, singboxRulesRelDir), 0o755); err != nil {
			return nil, fmt.Errorf("create sing-box rules dir: %w", err)
		}
		for rel, content := range localRuleFiles {
			if err := a.writeTextFileDirect(rel, content); err != nil {
				return nil, fmt.Errorf("write sing-box rule-set %s: %w", rel, err)
			}
		}
		if err := a.writeTextFileDirect(singboxActiveConfigRelPath, string(prettyJSON)); err != nil {
			return nil, fmt.Errorf("write sing-box config: %w", err)
		}
		if err := a.writeTextFileDirect("configs/singbox/config.runtime.json", string(prettyJSON)); err != nil {
			return nil, fmt.Errorf("write sing-box runtime config: %w", err)
		}
		reportBytes, _ := json.MarshalIndent(report, "", "  ")
		_ = a.writeTextFileDirect(singboxCompileReportRelPath, string(append(reportBytes, '\n')))
	}

	return &SingBoxCompileResult{
		JSON:        prettyJSON,
		RuntimeJSON: prettyJSON,
		Doc:         doc,
		Report:      report,
	}, nil
}

func buildSingBoxInbounds(cfg SetupConfig) []any {
	inbounds := []any{
		map[string]any{"type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": 6666},
		map[string]any{"type": "http", "tag": "http-in", "listen": "::", "listen_port": 7890},
		map[string]any{"type": "socks", "tag": "socks-in", "listen": "::", "listen_port": 7891},
		map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "::", "listen_port": 7892},
	}
	if isTUNProxyMode(cfg.LinuxProxyMode) {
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
	} else {
		inbounds = append(inbounds,
			map[string]any{"type": "redirect", "tag": "redir-in", "listen": "::", "listen_port": 7877},
			map[string]any{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7896},
		)
	}
	return inbounds
}

func singboxUpperHalfCIDR(cidr string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return cidr
	}
	p = p.Masked()
	bits := p.Bits()
	addr := p.Addr()
	if addr.Is4() && bits < 31 {
		b := addr.As4()
		b[bits/8] |= 1 << (7 - (bits % 8))
		return netip.PrefixFrom(netip.AddrFrom4(b), bits+1).String()
	}
	if addr.Is6() && bits < 127 {
		b := addr.As16()
		b[bits/8] |= 1 << (7 - (bits % 8))
		return netip.PrefixFrom(netip.AddrFrom16(b), bits+1).String()
	}
	return p.String()
}

func mapMihomoLogLevelToSingBox(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "silent", "panic", "fatal":
		return "panic"
	case "error":
		return "error"
	case "info":
		return "info"
	case "debug", "trace":
		return "debug"
	default:
		return "warn"
	}
}

func (a *App) collectMihomoNodesForSingBox(mihomo map[string]any, report *SingBoxCompileReport) []map[string]any {
	seen := map[string]bool{}
	var out []map[string]any
	appendNode := func(n map[string]any) {
		name := strings.TrimSpace(sbStr(n["name"]))
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, n)
	}
	for _, n := range toMapSlice(mihomo["proxies"]) {
		appendNode(n)
	}
	baseDir := filepath.Join(a.DataDir, "configs", "mihomo")
	providers := toMap(mihomo["proxy-providers"])
	for _, provName := range sortedMapKeys(providers) {
		pMap := toMap(providers[provName])
		rel := strings.TrimSpace(sbStr(pMap["path"]))
		if rel == "" {
			continue
		}
		fullPath := resolveMihomoRelativePath(baseDir, rel)
		if fullPath == "" {
			continue
		}
		nodes, err := readMihomoProviderNodes(fullPath)
		if err != nil {
			if !os.IsNotExist(err) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("provider %s read error: %v", provName, err))
			}
			continue
		}
		for _, n := range nodes {
			appendNode(n)
		}
	}
	// Include msf_manual.yaml even if not explicitly listed in proxy-providers.
	manualPath := filepath.Join(baseDir, "proxy_providers", "msf_manual.yaml")
	if nodes, err := readMihomoProviderNodes(manualPath); err == nil {
		for _, n := range nodes {
			appendNode(n)
		}
	}
	return out
}

func (a *App) collectMihomoProviderNodeMap(mihomo map[string]any) map[string][]string {
	result := map[string][]string{}
	baseDir := filepath.Join(a.DataDir, "configs", "mihomo")
	providers := toMap(mihomo["proxy-providers"])
	for _, provName := range sortedMapKeys(providers) {
		pMap := toMap(providers[provName])
		rel := strings.TrimSpace(sbStr(pMap["path"]))
		if rel == "" {
			continue
		}
		fullPath := resolveMihomoRelativePath(baseDir, rel)
		if fullPath == "" {
			continue
		}
		nodes, err := readMihomoProviderNodes(fullPath)
		if err != nil {
			continue
		}
		var names []string
		for _, n := range nodes {
			if name := strings.TrimSpace(sbStr(n["name"])); name != "" {
				names = append(names, name)
			}
		}
		result[provName] = names
	}
	return result
}

func resolveMihomoRelativePath(baseDir, rel string) string {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return ""
	}
	var candidate string
	if filepath.IsAbs(rel) {
		candidate = filepath.Clean(rel)
	} else {
		candidate = filepath.Clean(filepath.Join(baseDir, rel))
	}
	// Guard against directory traversal outside configs/mihomo.
	cleanBase := filepath.Clean(baseDir)
	if candidate != cleanBase && !strings.HasPrefix(candidate, cleanBase+string(os.PathSeparator)) {
		return ""
	}
	return candidate
}

func readMihomoProviderNodes(path string) ([]map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return toMapSlice(doc["proxies"]), nil
}
