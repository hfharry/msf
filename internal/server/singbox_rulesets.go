package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func (a *App) compileSingBoxRuleSets(
	ctx context.Context,
	mihomo map[string]any,
	opts SingBoxCompileOptions,
	report *SingBoxCompileReport,
) ([]any, map[string]string) {
	providers := toMap(mihomo["rule-providers"])
	ruleSets := []any{}
	localFiles := map[string]string{}
	baseDir := filepath.Join(a.DataDir, "configs", "mihomo")

	for _, tag := range sortedMapKeys(providers) {
		pMap := toMap(providers[tag])
		rawURL := strings.TrimSpace(sbStr(pMap["url"]))
		format := strings.ToLower(strings.TrimSpace(sbStr(pMap["format"])))
		behavior := strings.ToLower(strings.TrimSpace(sbStr(pMap["behavior"])))
		relPath := strings.TrimSpace(sbStr(pMap["path"]))

		// Map .mrs (MetaCubeX/meta-rules-dat & 666OS/rules) directly to Sing-Box .srs binary rule-sets.
		if format == "mrs" || strings.HasSuffix(strings.ToLower(rawURL), ".mrs") {
			srsURL := mapMRSToSRSURL(rawURL)
			if srsURL != "" {
				srsURL = a.EffectiveDownloadURL(srsURL)
				ruleSets = append(ruleSets, map[string]any{
					"type":   "remote",
					"tag":    tag,
					"format": "binary",
					"url":    srsURL,
				})
				continue
			}
		}

		// Local YAML / text / .list rule-providers -> convert to Sing-Box v3 headless rule-set JSON.
		var rawContent []byte
		if relPath != "" {
			if fullPath := resolveMihomoRelativePath(baseDir, relPath); fullPath != "" {
				rawContent, _ = os.ReadFile(fullPath)
			}
		}
		if len(rawContent) == 0 && opts.FetchMissingRuleSets && strings.HasPrefix(rawURL, "http") {
			fetchURL := a.EffectiveDownloadURL(rawURL)
			if fetched, err := fetchRuleSetWithTimeout(ctx, fetchURL, 5*time.Second); err == nil {
				rawContent = fetched
			}
		}
		headlessJSON := convertClashRuleProviderToSingBoxJSON(rawContent, behavior)
		safeName := safeFilename(tag) + ".json"
		localFiles[filepath.ToSlash(filepath.Join(singboxRulesRelDir, safeName))] = headlessJSON
		ruleSets = append(ruleSets, map[string]any{
			"type":   "local",
			"tag":    tag,
			"format": "source",
			"path":   "./rules/" + safeName,
		})
	}
	return ruleSets, localFiles
}

func mapMRSToSRSURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// MetaCubeX/meta-rules-dat: @meta/geo/{geosite,geoip}/<name>.mrs -> @sing/geo/{geosite,geoip}/<name>.srs
	if strings.Contains(raw, "meta-rules-dat") && strings.HasSuffix(strings.ToLower(raw), ".mrs") {
		out := strings.Replace(raw, "@meta/", "@sing/", 1)
		out = strings.Replace(out, "/meta/geo/", "/sing/geo/", 1)
		out = out[:len(out)-4] + ".srs"
		return out
	}
	// 666OS/rules: /mihomo/{domain,ipcidr}/<name>.mrs -> /singbox/{domain,ipcidr}/<name>.srs
	if strings.Contains(raw, "666OS/rules") && strings.HasSuffix(strings.ToLower(raw), ".mrs") {
		out := strings.Replace(raw, "/mihomo/", "/singbox/", 1)
		out = out[:len(out)-4] + ".srs"
		return out
	}
	return ""
}

func fetchRuleSetWithTimeout(ctx context.Context, rawURL string, timeout time.Duration) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func convertClashRuleProviderToSingBoxJSON(raw []byte, behavior string) string {
	var lines []string
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" {
		if strings.HasPrefix(trimmed, "payload:") || strings.Contains(trimmed, "\npayload:") {
			var doc struct {
				Payload []string `yaml:"payload"`
			}
			if err := yaml.Unmarshal(raw, &doc); err == nil && len(doc.Payload) > 0 {
				lines = doc.Payload
			}
		}
		if len(lines) == 0 {
			for _, line := range strings.Split(trimmed, "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
					continue
				}
				line = strings.TrimPrefix(line, "- ")
				line = strings.Trim(line, `"'`)
				if line != "" {
					lines = append(lines, line)
				}
			}
		}
	}

	var (
		domains        []string
		domainSuffixes []string
		domainKeywords []string
		domainRegex    []string
		ipCIDRs        []string
		srcIPCIDRs     []string
		processNames   []string
		networks       []string
		ports          []int
		portRanges     []string
		srcPorts       []int
		srcPortRanges  []string
	)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) == 1 {
			atom := parts[0]
			switch behavior {
			case "ipcidr":
				ipCIDRs = append(ipCIDRs, atom)
			default:
				if strings.HasPrefix(atom, "+.") {
					domainSuffixes = append(domainSuffixes, strings.TrimPrefix(atom, "+."))
				} else if strings.HasPrefix(atom, ".") {
					domainSuffixes = append(domainSuffixes, strings.TrimPrefix(atom, "."))
				} else {
					domains = append(domains, atom)
				}
			}
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch kind {
		case "DOMAIN":
			domains = append(domains, val)
		case "DOMAIN-SUFFIX":
			domainSuffixes = append(domainSuffixes, val)
		case "DOMAIN-KEYWORD":
			domainKeywords = append(domainKeywords, val)
		case "DOMAIN-REGEX":
			domainRegex = append(domainRegex, val)
		case "IP-CIDR", "IP-CIDR6":
			ipCIDRs = append(ipCIDRs, val)
		case "SRC-IP-CIDR":
			srcIPCIDRs = append(srcIPCIDRs, val)
		case "PROCESS-NAME":
			processNames = append(processNames, val)
		case "NETWORK":
			networks = append(networks, strings.ToLower(val))
		case "DST-PORT":
			p, pr := parseSingBoxPorts(val)
			ports = append(ports, p...)
			portRanges = append(portRanges, pr...)
		case "SRC-PORT":
			p, pr := parseSingBoxPorts(val)
			srcPorts = append(srcPorts, p...)
			srcPortRanges = append(srcPortRanges, pr...)
		}
	}

	rule := map[string]any{}
	if len(domains) > 0 {
		rule["domain"] = uniqueStrings(domains)
	}
	if len(domainSuffixes) > 0 {
		rule["domain_suffix"] = uniqueStrings(domainSuffixes)
	}
	if len(domainKeywords) > 0 {
		rule["domain_keyword"] = uniqueStrings(domainKeywords)
	}
	if len(domainRegex) > 0 {
		rule["domain_regex"] = uniqueStrings(domainRegex)
	}
	if len(ipCIDRs) > 0 {
		rule["ip_cidr"] = uniqueStrings(ipCIDRs)
	}
	if len(srcIPCIDRs) > 0 {
		rule["source_ip_cidr"] = uniqueStrings(srcIPCIDRs)
	}
	if len(processNames) > 0 {
		rule["process_name"] = uniqueStrings(processNames)
	}
	if len(networks) > 0 {
		rule["network"] = uniqueStrings(networks)
	}
	if len(ports) > 0 {
		rule["port"] = ports
	}
	if len(portRanges) > 0 {
		rule["port_range"] = uniqueStrings(portRanges)
	}
	if len(srcPorts) > 0 {
		rule["source_port"] = srcPorts
	}
	if len(srcPortRanges) > 0 {
		rule["source_port_range"] = uniqueStrings(srcPortRanges)
	}

	rules := []any{}
	if len(rule) > 0 {
		rules = append(rules, rule)
	} else {
		rules = append(rules, map[string]any{"domain": []string{"__msf_empty_placeholder__.invalid"}})
	}
	out, _ := json.MarshalIndent(map[string]any{
		"version": 3,
		"rules":   rules,
	}, "", "  ")
	return string(append(out, '\n'))
}

func (a *App) compileSingBoxRouteRules(
	mihomo map[string]any,
	validTargets map[string]bool,
	existingRuleSets []any,
	report *SingBoxCompileReport,
) ([]any, string, []any) {
	registeredRS := map[string]bool{}
	for _, raw := range existingRuleSets {
		if m, ok := raw.(map[string]any); ok {
			if tag, ok := m["tag"].(string); ok {
				registeredRS[tag] = true
			}
		}
	}
	var autoRS []any
	ensureGeoRuleSet := func(kind, name string) string {
		tag := "msf_" + kind + "_" + strings.ToLower(name)
		if !registeredRS[tag] {
			registeredRS[tag] = true
			rawURL := fmt.Sprintf("https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/%s/%s.srs", kind, strings.ToLower(name))
			autoRS = append(autoRS, map[string]any{
				"type":   "remote",
				"tag":    tag,
				"format": "binary",
				"url":    a.EffectiveDownloadURL(rawURL),
			})
		}
		return tag
	}

	var out []any
	finalTag := ""
	for _, raw := range toStringList(mihomo["rules"]) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// Handle logical rules: AND,((...),(...)),TARGET / OR / NOT
		upper := strings.ToUpper(raw)
		if strings.HasPrefix(upper, "AND,") || strings.HasPrefix(upper, "OR,") || strings.HasPrefix(upper, "NOT,") {
			if rule, ok := parseLogicalClashRule(raw, validTargets, ensureGeoRuleSet); ok {
				out = append(out, rule)
				continue
			}
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipped unparseable logical rule: %s", raw))
			continue
		}

		parts := strings.Split(raw, ",")
		if len(parts) < 2 {
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		if kind == "MATCH" {
			finalTag = strings.TrimSpace(parts[1])
			continue
		}
		if len(parts) < 3 {
			continue
		}
		val := strings.TrimSpace(parts[1])
		target := strings.TrimSpace(parts[2])
		rule := buildSingBoxMatcher(kind, val, ensureGeoRuleSet)
		if rule == nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipped unsupported rule type %s in %q", kind, raw))
			continue
		}
		if !applyRuleTarget(rule, target, validTargets) {
			continue
		}
		out = append(out, rule)
	}
	return out, finalTag, autoRS
}

func buildSingBoxMatcher(kind, val string, ensureGeoRuleSet func(kind, name string) string) map[string]any {
	switch kind {
	case "DOMAIN":
		return map[string]any{"domain": []string{val}}
	case "DOMAIN-SUFFIX":
		return map[string]any{"domain_suffix": []string{val}}
	case "DOMAIN-KEYWORD":
		return map[string]any{"domain_keyword": []string{val}}
	case "DOMAIN-REGEX":
		return map[string]any{"domain_regex": []string{val}}
	case "GEOSITE":
		tag := ensureGeoRuleSet("geosite", val)
		return map[string]any{"rule_set": []string{tag}}
	case "GEOIP":
		low := strings.ToLower(val)
		if low == "private" || low == "lan" {
			return map[string]any{"ip_is_private": true}
		}
		tag := ensureGeoRuleSet("geoip", low)
		return map[string]any{"rule_set": []string{tag}}
	case "IP-CIDR", "IP-CIDR6":
		return map[string]any{"ip_cidr": []string{val}}
	case "SRC-IP-CIDR":
		return map[string]any{"source_ip_cidr": []string{val}}
	case "DST-PORT":
		p, pr := parseSingBoxPorts(val)
		m := map[string]any{}
		if len(p) > 0 {
			m["port"] = p
		}
		if len(pr) > 0 {
			m["port_range"] = pr
		}
		if len(m) == 0 {
			return nil
		}
		return m
	case "SRC-PORT":
		p, pr := parseSingBoxPorts(val)
		m := map[string]any{}
		if len(p) > 0 {
			m["source_port"] = p
		}
		if len(pr) > 0 {
			m["source_port_range"] = pr
		}
		if len(m) == 0 {
			return nil
		}
		return m
	case "NETWORK":
		return map[string]any{"network": []string{strings.ToLower(val)}}
	case "PROCESS-NAME":
		return map[string]any{"process_name": []string{val}}
	case "RULE-SET":
		return map[string]any{"rule_set": []string{val}}
	default:
		return nil
	}
}

func applyRuleTarget(rule map[string]any, target string, validTargets map[string]bool) bool {
	upper := strings.ToUpper(strings.TrimSpace(target))
	switch upper {
	case "REJECT":
		rule["action"] = "reject"
		return true
	case "REJECT-DROP":
		rule["action"] = "reject"
		rule["method"] = "drop"
		return true
	case "PASS":
		return false
	default:
		if validTargets[target] {
			rule["outbound"] = target
		} else {
			rule["outbound"] = "DIRECT"
		}
		return true
	}
}

func parseLogicalClashRule(raw string, validTargets map[string]bool, ensureGeoRuleSet func(kind, name string) string) (map[string]any, bool) {
	comma := strings.Index(raw, ",")
	if comma <= 0 {
		return nil, false
	}
	op := strings.ToUpper(strings.TrimSpace(raw[:comma]))
	rest := strings.TrimSpace(raw[comma+1:])
	// Find matching closing paren for the condition expression.
	depth := 0
	endIdx := -1
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				endIdx = i
			}
		}
		if endIdx >= 0 {
			break
		}
	}
	if endIdx <= 0 {
		return nil, false
	}
	expr := rest[1:endIdx]
	tail := strings.TrimPrefix(strings.TrimSpace(rest[endIdx+1:]), ",")
	targetParts := strings.Split(tail, ",")
	if len(targetParts) == 0 || strings.TrimSpace(targetParts[0]) == "" {
		return nil, false
	}
	target := strings.TrimSpace(targetParts[0])

	var subRules []any
	for _, sub := range splitTopLevelParenGroups(expr) {
		sub = strings.TrimSpace(sub)
		if strings.HasPrefix(sub, "(") && strings.HasSuffix(sub, ")") {
			sub = sub[1 : len(sub)-1]
		}
		subParts := strings.Split(sub, ",")
		if len(subParts) < 2 {
			continue
		}
		m := buildSingBoxMatcher(strings.ToUpper(strings.TrimSpace(subParts[0])), strings.TrimSpace(subParts[1]), ensureGeoRuleSet)
		if m != nil {
			subRules = append(subRules, m)
		}
	}
	if len(subRules) == 0 {
		return nil, false
	}
	mode := "and"
	invert := false
	switch op {
	case "OR":
		mode = "or"
	case "NOT":
		mode = "and"
		invert = true
	}
	rule := map[string]any{
		"type":  "logical",
		"mode":  mode,
		"rules": subRules,
	}
	if invert {
		rule["invert"] = true
	}
	if !applyRuleTarget(rule, target, validTargets) {
		return nil, false
	}
	return rule, true
}

func splitTopLevelParenGroups(expr string) []string {
	var groups []string
	depth := 0
	start := -1
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth == 0 && start >= 0 {
				groups = append(groups, expr[start:i+1])
				start = -1
			}
		}
	}
	return groups
}

func parseSingBoxPorts(raw string) ([]int, []string) {
	var ports []int
	var ranges []string
	for _, token := range strings.Split(raw, "/") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			ranges = append(ranges, strings.Replace(token, "-", ":", 1))
			continue
		}
		if n, err := strconv.Atoi(token); err == nil && n > 0 && n <= 65535 {
			ports = append(ports, n)
		}
	}
	return ports, ranges
}
