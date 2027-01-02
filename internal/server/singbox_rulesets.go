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
	"sync"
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
	referenced := collectReferencedRuleSets(mihomo)
	ruleSets := []any{}
	localFiles := map[string]string{}
	baseDir := filepath.Join(a.DataDir, "configs", "mihomo")
	nowISO := time.Now().UTC().Format(time.RFC3339)

	type pendingFetch struct {
		tag      string
		behavior string
		rawURL   string
		safeName string
		rawBytes []byte
		fetchErr error
	}
	var toFetch []*pendingFetch
	tagOrder := sortedMapKeys(providers)

	type resolvedProvider struct {
		tag      string
		entry    map[string]any
		stat     RuleSetCompileStat
		pending  *pendingFetch
		safeName string
		behavior string
		rawURL   string
		rawCount int
	}
	resolved := make([]*resolvedProvider, 0, len(tagOrder))

	for _, tag := range tagOrder {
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
				resolved = append(resolved, &resolvedProvider{
					tag: tag,
					entry: map[string]any{
						"type":   "remote",
						"tag":    tag,
						"format": "binary",
						"url":    srsURL,
					},
					stat: RuleSetCompileStat{
						Tag:             tag,
						Source:          "remote_srs",
						RawCount:        -1,
						EffectiveCount:  -1,
						LastSucceededAt: nowISO,
					},
				})
				continue
			}
		}

		safeName := safeFilename(tag) + ".json"
		var rawContent []byte
		var readErr error
		if relPath != "" {
			if fullPath := resolveMihomoRelativePath(baseDir, relPath); fullPath != "" {
				rawContent, readErr = os.ReadFile(fullPath)
			}
		}
		if len(rawContent) > 0 {
			headlessJSON, rawCount, effectiveCount := convertClashRuleProviderToSingBox(rawContent, behavior)
			if effectiveCount > 0 {
				stat := RuleSetCompileStat{
					Tag:             tag,
					Source:          "local_file",
					RawCount:        rawCount,
					EffectiveCount:  effectiveCount,
					LastSucceededAt: nowISO,
				}
				localFiles[filepath.ToSlash(filepath.Join(singboxRulesRelDir, safeName))] = headlessJSON
				if metaBytes, err := json.MarshalIndent(stat, "", "  "); err == nil {
					localFiles[filepath.ToSlash(filepath.Join(singboxRulesRelDir, safeFilename(tag)+".meta.json"))] = string(append(metaBytes, '\n'))
				}
				resolved = append(resolved, &resolvedProvider{
					tag: tag,
					entry: map[string]any{
						"type":   "local",
						"tag":    tag,
						"format": "source",
						"path":   "./rules/" + safeName,
					},
					stat: stat,
				})
				continue
			}
		}

		rp := &resolvedProvider{
			tag:      tag,
			safeName: safeName,
			behavior: behavior,
			rawURL:   rawURL,
		}
		if readErr != nil && !os.IsNotExist(readErr) {
			rp.stat.Error = readErr.Error()
		}
		if opts.FetchMissingRuleSets && strings.HasPrefix(rawURL, "http") {
			pf := &pendingFetch{tag: tag, behavior: behavior, rawURL: rawURL, safeName: safeName}
			rp.pending = pf
			toFetch = append(toFetch, pf)
		}
		resolved = append(resolved, rp)
	}

	// Fetch missing HTTP rule-sets concurrently with bounded workers & total budget.
	if len(toFetch) > 0 {
		fetchCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, item := range toFetch {
			wg.Add(1)
			go func(pf *pendingFetch) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-fetchCtx.Done():
					pf.fetchErr = fetchCtx.Err()
					return
				}
				fetchURL := a.EffectiveDownloadURL(pf.rawURL)
				pf.rawBytes, pf.fetchErr = fetchRuleSetWithTimeout(fetchCtx, fetchURL, 4*time.Second)
			}(item)
		}
		wg.Wait()
	}

	for _, rp := range resolved {
		if rp.entry != nil {
			ruleSets = append(ruleSets, rp.entry)
			report.RuleSets = append(report.RuleSets, rp.stat)
			continue
		}

		if rp.pending != nil && rp.pending.fetchErr == nil && len(rp.pending.rawBytes) > 0 {
			headlessJSON, rawCount, effectiveCount := convertClashRuleProviderToSingBox(rp.pending.rawBytes, rp.behavior)
			if effectiveCount > 0 {
				stat := RuleSetCompileStat{
					Tag:             rp.tag,
					Source:          "remote_fetched",
					RawCount:        rawCount,
					EffectiveCount:  effectiveCount,
					LastSucceededAt: nowISO,
				}
				localFiles[filepath.ToSlash(filepath.Join(singboxRulesRelDir, rp.safeName))] = headlessJSON
				if metaBytes, err := json.MarshalIndent(stat, "", "  "); err == nil {
					localFiles[filepath.ToSlash(filepath.Join(singboxRulesRelDir, safeFilename(rp.tag)+".meta.json"))] = string(append(metaBytes, '\n'))
				}
				ruleSets = append(ruleSets, map[string]any{
					"type":   "local",
					"tag":    rp.tag,
					"format": "source",
					"path":   "./rules/" + rp.safeName,
				})
				report.RuleSets = append(report.RuleSets, stat)
				continue
			}
		}

		// Fall back to previously verified cached compiled rule-set on disk (never placeholder).
		if cachedStat, ok := loadVerifiedSingBoxRuleSetCache(a.DataDir, rp.tag, rp.safeName); ok {
			ruleSets = append(ruleSets, map[string]any{
				"type":   "local",
				"tag":    rp.tag,
				"format": "source",
				"path":   "./rules/" + rp.safeName,
			})
			report.RuleSets = append(report.RuleSets, cachedStat)
			continue
		}

		errMsg := rp.stat.Error
		if errMsg == "" && rp.pending != nil && rp.pending.fetchErr != nil {
			errMsg = rp.pending.fetchErr.Error()
		}
		if errMsg == "" {
			errMsg = "local rule file missing or empty"
		}
		stat := RuleSetCompileStat{
			Tag:            rp.tag,
			Source:         "missing",
			RawCount:       rp.rawCount,
			EffectiveCount: 0,
			Error:          errMsg,
		}
		report.RuleSets = append(report.RuleSets, stat)
		if referenced[rp.tag] {
			report.BlockingErrors = append(report.BlockingErrors, fmt.Sprintf("required rule-set %q is missing or empty (%s)", rp.tag, errMsg))
		} else {
			report.Warnings = append(report.Warnings, fmt.Sprintf("unreferenced rule-set %q is missing or empty (%s)", rp.tag, errMsg))
		}
	}
	return ruleSets, localFiles
}

func collectReferencedRuleSets(mihomo map[string]any) map[string]bool {
	refs := map[string]bool{}
	scanAtom := func(expr string) {
		parts := strings.Split(strings.TrimSpace(expr), ",")
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "RULE-SET") {
			if tag := strings.TrimSpace(parts[1]); tag != "" {
				refs[tag] = true
			}
		}
	}
	for _, raw := range toStringList(mihomo["rules"]) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		upper := strings.ToUpper(raw)
		if strings.HasPrefix(upper, "AND,") || strings.HasPrefix(upper, "OR,") || strings.HasPrefix(upper, "NOT,") {
			for _, sub := range splitTopLevelParenGroups(raw) {
				sub = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(sub), ")"), "(")
				for _, inner := range splitTopLevelParenGroups(sub) {
					scanAtom(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(inner), ")"), "("))
				}
				scanAtom(sub)
			}
			continue
		}
		scanAtom(raw)
	}
	return refs
}

func loadVerifiedSingBoxRuleSetCache(dataDir, tag, safeName string) (RuleSetCompileStat, bool) {
	jsonPath := filepath.Join(dataDir, singboxRulesRelDir, safeName)
	data, err := os.ReadFile(jsonPath)
	if err != nil || len(data) == 0 {
		return RuleSetCompileStat{}, false
	}
	if strings.Contains(string(data), "__msf_empty_placeholder__") {
		return RuleSetCompileStat{}, false
	}
	var doc struct {
		Version int              `json:"version"`
		Rules   []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Version < 1 || len(doc.Rules) == 0 {
		return RuleSetCompileStat{}, false
	}
	effective := 0
	for _, r := range doc.Rules {
		for _, v := range r {
			if arr, ok := v.([]any); ok {
				effective += len(arr)
			} else if v != nil {
				effective++
			}
		}
	}
	if effective == 0 {
		return RuleSetCompileStat{}, false
	}
	stat := RuleSetCompileStat{
		Tag:            tag,
		Source:         "verified_cache",
		RawCount:       effective,
		EffectiveCount: effective,
	}
	metaPath := filepath.Join(dataDir, singboxRulesRelDir, safeFilename(tag)+".meta.json")
	if metaRaw, err := os.ReadFile(metaPath); err == nil {
		var saved RuleSetCompileStat
		if json.Unmarshal(metaRaw, &saved) == nil {
			if saved.RawCount > 0 {
				stat.RawCount = saved.RawCount
			}
			if saved.EffectiveCount > 0 {
				stat.EffectiveCount = saved.EffectiveCount
			}
			stat.LastSucceededAt = saved.LastSucceededAt
		}
	}
	if stat.LastSucceededAt == "" {
		if fi, err := os.Stat(jsonPath); err == nil {
			stat.LastSucceededAt = fi.ModTime().UTC().Format(time.RFC3339)
		}
	}
	return stat, true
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
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: timeout, Transport: tr}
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
	out, _, _ := convertClashRuleProviderToSingBox(raw, behavior)
	return out
}

func convertClashRuleProviderToSingBox(raw []byte, behavior string) (string, int, int) {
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

	effectiveCount := 0
	rule := map[string]any{}
	if len(domains) > 0 {
		u := uniqueStrings(domains)
		rule["domain"] = u
		effectiveCount += len(u)
	}
	if len(domainSuffixes) > 0 {
		u := uniqueStrings(domainSuffixes)
		rule["domain_suffix"] = u
		effectiveCount += len(u)
	}
	if len(domainKeywords) > 0 {
		u := uniqueStrings(domainKeywords)
		rule["domain_keyword"] = u
		effectiveCount += len(u)
	}
	if len(domainRegex) > 0 {
		u := uniqueStrings(domainRegex)
		rule["domain_regex"] = u
		effectiveCount += len(u)
	}
	if len(ipCIDRs) > 0 {
		u := uniqueStrings(ipCIDRs)
		rule["ip_cidr"] = u
		effectiveCount += len(u)
	}
	if len(srcIPCIDRs) > 0 {
		u := uniqueStrings(srcIPCIDRs)
		rule["source_ip_cidr"] = u
		effectiveCount += len(u)
	}
	if len(processNames) > 0 {
		u := uniqueStrings(processNames)
		rule["process_name"] = u
		effectiveCount += len(u)
	}
	if len(networks) > 0 {
		u := uniqueStrings(networks)
		rule["network"] = u
		effectiveCount += len(u)
	}
	if len(ports) > 0 {
		rule["port"] = ports
		effectiveCount += len(ports)
	}
	if len(portRanges) > 0 {
		u := uniqueStrings(portRanges)
		rule["port_range"] = u
		effectiveCount += len(u)
	}
	if len(srcPorts) > 0 {
		rule["source_port"] = srcPorts
		effectiveCount += len(srcPorts)
	}
	if len(srcPortRanges) > 0 {
		u := uniqueStrings(srcPortRanges)
		rule["source_port_range"] = u
		effectiveCount += len(u)
	}

	if effectiveCount == 0 {
		return "", len(lines), 0
	}
	out, _ := json.MarshalIndent(map[string]any{
		"version": 3,
		"rules":   []any{rule},
	}, "", "  ")
	return string(append(out, '\n')), len(lines), effectiveCount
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
			rule, parsed, skippedPass := parseLogicalClashRule(raw, validTargets, ensureGeoRuleSet, report)
			if skippedPass {
				continue
			}
			if parsed {
				out = append(out, rule)
				continue
			}
			msg := fmt.Sprintf("unparseable or unsupported logical rule: %s", raw)
			report.Warnings = append(report.Warnings, msg)
			report.BlockingErrors = append(report.BlockingErrors, msg)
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
			msg := fmt.Sprintf("unsupported rule type %s in %q", kind, raw)
			report.Warnings = append(report.Warnings, msg)
			report.BlockingErrors = append(report.BlockingErrors, msg)
			continue
		}
		if kind == "RULE-SET" && !registeredRS[val] {
			msg := fmt.Sprintf("rule %q references unavailable rule-set %q", raw, val)
			report.BlockingErrors = append(report.BlockingErrors, msg)
			continue
		}
		if !applyRuleTarget(rule, target, validTargets, raw, report) {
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

func applyRuleTarget(rule map[string]any, target string, validTargets map[string]bool, rawRule string, report *SingBoxCompileReport) bool {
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
			return true
		}
		if report != nil {
			report.BlockingErrors = append(report.BlockingErrors, fmt.Sprintf("rule %q targets unavailable or unsupported outbound %q", rawRule, target))
		}
		return false
	}
}

func parseLogicalClashRule(raw string, validTargets map[string]bool, ensureGeoRuleSet func(kind, name string) string, report *SingBoxCompileReport) (map[string]any, bool, bool) {
	comma := strings.Index(raw, ",")
	if comma <= 0 {
		return nil, false, false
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
		return nil, false, false
	}
	expr := rest[1:endIdx]
	tail := strings.TrimPrefix(strings.TrimSpace(rest[endIdx+1:]), ",")
	targetParts := strings.Split(tail, ",")
	if len(targetParts) == 0 || strings.TrimSpace(targetParts[0]) == "" {
		return nil, false, false
	}
	target := strings.TrimSpace(targetParts[0])
	if strings.EqualFold(target, "PASS") {
		return nil, false, true
	}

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
		return nil, false, false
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
	if !applyRuleTarget(rule, target, validTargets, raw, report) {
		return nil, false, false
	}
	return rule, true, false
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
