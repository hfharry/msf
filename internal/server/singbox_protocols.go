package server

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
)

var allowedShadowsocksCiphers = map[string]bool{
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
	"aes-128-gcm":                   true,
	"aes-192-gcm":                   true,
	"aes-256-gcm":                   true,
	"chacha20-ietf-poly1305":        true,
	"xchacha20-ietf-poly1305":       true,
	"none":                          true,
}

func compileSingBoxNodes(nodes []map[string]any, report *SingBoxCompileReport) (outbounds []map[string]any, endpoints []map[string]any, skipped []string) {
	skippedSet := map[string]bool{}
	rawDetours := map[string]string{}
	compiledTags := map[string]bool{}

	for _, n := range nodes {
		name := strings.TrimSpace(sbStr(n["name"]))
		typ := strings.ToLower(strings.TrimSpace(sbStr(n["type"])))
		if name == "" {
			continue
		}
		if dp := strings.TrimSpace(sbStr(n["dialer-proxy"])); dp != "" {
			rawDetours[name] = dp
		}
		ob, isEndpoint, skipReason := convertMihomoNodeToSingBox(n)
		if skipReason != "" {
			report.SkippedNodes = append(report.SkippedNodes, SkippedNodeWarning{
				Name:   name,
				Type:   typ,
				Reason: skipReason,
			})
			skippedSet[name] = true
			continue
		}
		if isEndpoint {
			endpoints = append(endpoints, ob)
		} else {
			outbounds = append(outbounds, ob)
		}
		compiledTags[name] = true
	}

	// Wire dialer-proxy -> detour, skipping nodes whose detour target was skipped or missing.
	filterValid := func(items []map[string]any) []map[string]any {
		kept := make([]map[string]any, 0, len(items))
		for _, item := range items {
			tag, _ := item["tag"].(string)
			if dp, ok := rawDetours[tag]; ok && dp != "" {
				if skippedSet[dp] || !compiledTags[dp] {
					report.SkippedNodes = append(report.SkippedNodes, SkippedNodeWarning{
						Name:   tag,
						Type:   sbStr(item["type"]),
						Reason: fmt.Sprintf("dialer-proxy %q unavailable or skipped", dp),
					})
					skippedSet[tag] = true
					delete(compiledTags, tag)
					continue
				}
				item["detour"] = dp
			}
			kept = append(kept, item)
		}
		return kept
	}
	outbounds = filterValid(outbounds)
	endpoints = filterValid(endpoints)

	for name := range skippedSet {
		skipped = append(skipped, name)
	}
	sort.Strings(skipped)
	return outbounds, endpoints, skipped
}

func convertMihomoNodeToSingBox(n map[string]any) (result map[string]any, isEndpoint bool, skipReason string) {
	name := strings.TrimSpace(sbStr(n["name"]))
	typ := strings.ToLower(strings.TrimSpace(sbStr(n["type"])))
	server := strings.TrimSpace(sbStr(n["server"]))
	port := intMapValue(n, "port", 0)

	switch typ {
	case "ss", "shadowsocks":
		cipher := strings.ToLower(strings.TrimSpace(sbStr(n["cipher"])))
		if !allowedShadowsocksCiphers[cipher] {
			return nil, false, fmt.Sprintf("unsupported legacy shadowsocks cipher %q", cipher)
		}
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "shadowsocks",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"method":      cipher,
			"password":    sbStr(n["password"]),
		}
		if boolMapValue(n, "udp-over-tcp", false) {
			ob["udp_over_tcp"] = map[string]any{"enabled": true}
		}
		if plugin := strings.TrimSpace(sbStr(n["plugin"])); plugin != "" {
			if plugin == "obfs" {
				plugin = "obfs-local"
			}
			ob["plugin"] = plugin
			if pOpts := formatSingBoxPluginOpts(plugin, toMap(n["plugin-opts"])); pOpts != "" {
				ob["plugin_opts"] = pOpts
			}
		}
		return ob, false, ""

	case "vmess":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "vmess",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"uuid":        sbStr(n["uuid"]),
			"security":    firstNonEmpty(sbStr(n["cipher"]), "auto"),
			"alter_id":    intMapValue(n, "alterId", 0),
		}
		if boolMapValue(n, "global-padding", false) {
			ob["global_padding"] = true
		}
		if boolMapValue(n, "authenticated-length", false) {
			ob["authenticated_length"] = true
		}
		if pe := strings.TrimSpace(sbStr(n["packet-encoding"])); pe != "" {
			ob["packet_encoding"] = pe
		}
		if tlsObj := buildSingBoxTLS(n, boolMapValue(n, "tls", false)); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if tr := buildSingBoxTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob, false, ""

	case "vless":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "vless",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"uuid":        sbStr(n["uuid"]),
		}
		if flow := strings.TrimSpace(sbStr(n["flow"])); flow != "" {
			ob["flow"] = flow
		}
		if pe := strings.TrimSpace(sbStr(n["packet-encoding"])); pe != "" {
			ob["packet_encoding"] = pe
		}
		if tlsObj := buildSingBoxTLS(n, boolMapValue(n, "tls", false) || toMap(n["reality-opts"]) != nil); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if tr := buildSingBoxTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob, false, ""

	case "trojan":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "trojan",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"password":    sbStr(n["password"]),
		}
		if tlsObj := buildSingBoxTLS(n, true); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if tr := buildSingBoxTransport(n); tr != nil {
			ob["transport"] = tr
		}
		return ob, false, ""

	case "hysteria2", "hy2":
		if server == "" || (port <= 0 && strings.TrimSpace(sbStr(n["ports"])) == "") {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":     "hysteria2",
			"tag":      name,
			"server":   server,
			"password": sbStr(n["password"]),
		}
		if port > 0 {
			ob["server_port"] = port
		}
		if sp := parseSingBoxServerPorts(sbStr(n["ports"])); len(sp) > 0 {
			ob["server_ports"] = sp
		}
		if up := parseMbpsValue(n["up"]); up > 0 {
			ob["up_mbps"] = up
		}
		if down := parseMbpsValue(n["down"]); down > 0 {
			ob["down_mbps"] = down
		}
		if obfsType := strings.TrimSpace(sbStr(n["obfs"])); obfsType != "" {
			ob["obfs"] = map[string]any{
				"type":     obfsType,
				"password": sbStr(n["obfs-password"]),
			}
		}
		if tlsObj := buildSingBoxTLS(n, true); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		return ob, false, ""

	case "hysteria":
		if server == "" || (port <= 0 && strings.TrimSpace(sbStr(n["ports"])) == "") {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":   "hysteria",
			"tag":    name,
			"server": server,
		}
		if port > 0 {
			ob["server_port"] = port
		}
		if sp := parseSingBoxServerPorts(sbStr(n["ports"])); len(sp) > 0 {
			ob["server_ports"] = sp
		}
		if authStr := firstNonEmpty(sbStr(n["auth-str"]), sbStr(n["auth_str"])); authStr != "" {
			ob["auth_str"] = authStr
		}
		if up := parseMbpsValue(n["up"]); up > 0 {
			ob["up_mbps"] = up
		}
		if down := parseMbpsValue(n["down"]); down > 0 {
			ob["down_mbps"] = down
		}
		if obfs := strings.TrimSpace(sbStr(n["obfs"])); obfs != "" {
			ob["obfs"] = obfs
		}
		if tlsObj := buildSingBoxTLS(n, true); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		return ob, false, ""

	case "tuic":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":               "tuic",
			"tag":                name,
			"server":             server,
			"server_port":        port,
			"uuid":               sbStr(n["uuid"]),
			"password":           sbStr(n["password"]),
			"congestion_control": firstNonEmpty(sbStr(n["congestion-controller"]), sbStr(n["congestion_control"]), "bbr"),
		}
		if mode := firstNonEmpty(sbStr(n["udp-relay-mode"]), sbStr(n["udp_relay_mode"])); mode != "" {
			ob["udp_relay_mode"] = mode
		}
		if boolMapValue(n, "reduce-rtt", false) || boolMapValue(n, "zero-rtt-handshake", false) {
			ob["zero_rtt_handshake"] = true
		}
		if tlsObj := buildSingBoxTLS(n, true); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		return ob, false, ""

	case "wireguard", "wg":
		return convertWireGuardEndpoint(n)

	case "anytls":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "anytls",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"password":    sbStr(n["password"]),
		}
		if v := intMapValue(n, "idle-session-check-interval", 0); v > 0 {
			ob["idle_session_check_interval"] = fmt.Sprintf("%ds", v)
		}
		if v := intMapValue(n, "idle-session-timeout", 0); v > 0 {
			ob["idle_session_timeout"] = fmt.Sprintf("%ds", v)
		}
		if v := intMapValue(n, "min-idle-session", 0); v > 0 {
			ob["min_idle_session"] = v
		}
		if tlsObj := buildSingBoxTLS(n, true); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		return ob, false, ""

	case "socks5", "socks":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "socks",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"version":     "5",
		}
		if u := strings.TrimSpace(sbStr(n["username"])); u != "" {
			ob["username"] = u
		}
		if p := sbStr(n["password"]); p != "" {
			ob["password"] = p
		}
		if boolMapValue(n, "udp-over-tcp", false) {
			ob["udp_over_tcp"] = map[string]any{"enabled": true}
		}
		return ob, false, ""

	case "http":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "http",
			"tag":         name,
			"server":      server,
			"server_port": port,
		}
		if u := strings.TrimSpace(sbStr(n["username"])); u != "" {
			ob["username"] = u
		}
		if p := sbStr(n["password"]); p != "" {
			ob["password"] = p
		}
		if tlsObj := buildSingBoxTLS(n, boolMapValue(n, "tls", false)); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		return ob, false, ""

	case "ssh":
		if server == "" || port <= 0 {
			return nil, false, "missing server or port"
		}
		ob := map[string]any{
			"type":        "ssh",
			"tag":         name,
			"server":      server,
			"server_port": port,
			"user":        firstNonEmpty(sbStr(n["username"]), sbStr(n["user"]), "root"),
		}
		if p := sbStr(n["password"]); p != "" {
			ob["password"] = p
		}
		if pk := sbStr(n["private-key"]); pk != "" {
			ob["private_key"] = pk
		}
		if hk := toStringList(n["host-key"]); len(hk) > 0 {
			ob["host_key"] = hk
		}
		return ob, false, ""

	default:
		return nil, false, fmt.Sprintf("unsupported protocol %q in sing-box", typ)
	}
}

func convertWireGuardEndpoint(n map[string]any) (map[string]any, bool, string) {
	name := strings.TrimSpace(sbStr(n["name"]))
	privKey := strings.TrimSpace(sbStr(n["private-key"]))
	if privKey == "" {
		return nil, true, "wireguard missing private-key"
	}
	var addrs []string
	if ip := ensureCIDRPrefix(sbStr(n["ip"]), 32); ip != "" {
		addrs = append(addrs, ip)
	}
	if ip6 := ensureCIDRPrefix(sbStr(n["ipv6"]), 128); ip6 != "" {
		addrs = append(addrs, ip6)
	}
	if len(addrs) == 0 {
		return nil, true, "wireguard missing local ip/ipv6 address"
	}

	var peers []any
	if rawPeers := toMapSlice(n["peers"]); len(rawPeers) > 0 {
		for _, p := range rawPeers {
			peer := map[string]any{
				"address":     sbStr(p["server"]),
				"port":        intMapValue(p, "port", 51820),
				"public_key":  sbStr(p["public-key"]),
				"allowed_ips": []string{"0.0.0.0/0", "::/0"},
			}
			if psk := strings.TrimSpace(sbStr(p["pre-shared-key"])); psk != "" {
				peer["pre_shared_key"] = psk
			}
			if allowed := toStringList(p["allowed-ips"]); len(allowed) > 0 {
				peer["allowed_ips"] = allowed
			}
			if res := toIntSlice(p["reserved"]); len(res) == 3 {
				peer["reserved"] = res
			}
			peers = append(peers, peer)
		}
	} else {
		server := strings.TrimSpace(sbStr(n["server"]))
		pubKey := strings.TrimSpace(sbStr(n["public-key"]))
		if server == "" || pubKey == "" {
			return nil, true, "wireguard missing peer server or public-key"
		}
		peer := map[string]any{
			"address":     server,
			"port":        intMapValue(n, "port", 51820),
			"public_key":  pubKey,
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
		if psk := strings.TrimSpace(sbStr(n["pre-shared-key"])); psk != "" {
			peer["pre_shared_key"] = psk
		}
		if allowed := toStringList(n["allowed-ips"]); len(allowed) > 0 {
			peer["allowed_ips"] = allowed
		}
		if res := toIntSlice(n["reserved"]); len(res) == 3 {
			peer["reserved"] = res
		}
		peers = append(peers, peer)
	}

	ep := map[string]any{
		"type":        "wireguard",
		"tag":         name,
		"address":     addrs,
		"private_key": privKey,
		"peers":       peers,
	}
	if mtu := intMapValue(n, "mtu", 0); mtu > 0 {
		ep["mtu"] = mtu
	}
	return ep, true, ""
}

func buildSingBoxTLS(n map[string]any, enabled bool) map[string]any {
	if !enabled {
		return nil
	}
	tlsObj := map[string]any{"enabled": true}
	if sni := firstNonEmpty(sbStr(n["servername"]), sbStr(n["sni"])); sni != "" {
		tlsObj["server_name"] = sni
	}
	if boolMapValue(n, "skip-cert-verify", false) {
		tlsObj["insecure"] = true
	}
	if alpn := toStringList(n["alpn"]); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}
	if fp := strings.TrimSpace(sbStr(n["client-fingerprint"])); fp != "" {
		tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	if reality := toMap(n["reality-opts"]); reality != nil {
		if pubKey := strings.TrimSpace(sbStr(reality["public-key"])); pubKey != "" {
			rObj := map[string]any{
				"enabled":    true,
				"public_key": pubKey,
			}
			if sid := strings.TrimSpace(sbStr(reality["short-id"])); sid != "" {
				rObj["short_id"] = sid
			}
			tlsObj["reality"] = rObj
			if _, hasUTLS := tlsObj["utls"]; !hasUTLS {
				tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
			}
		}
	}
	return tlsObj
}

func buildSingBoxTransport(n map[string]any) map[string]any {
	netType := strings.ToLower(strings.TrimSpace(sbStr(n["network"])))
	switch netType {
	case "ws":
		wsOpts := toMap(n["ws-opts"])
		tr := map[string]any{"type": "ws"}
		if path := strings.TrimSpace(sbStr(wsOpts["path"])); path != "" {
			tr["path"] = path
		}
		if hdrs := toMap(wsOpts["headers"]); len(hdrs) > 0 {
			tr["headers"] = hdrs
		}
		if med := intMapValue(wsOpts, "max-early-data", 0); med > 0 {
			tr["max_early_data"] = med
		}
		if edhn := strings.TrimSpace(sbStr(wsOpts["early-data-header-name"])); edhn != "" {
			tr["early_data_header_name"] = edhn
		}
		return tr
	case "grpc":
		grpcOpts := toMap(n["grpc-opts"])
		tr := map[string]any{"type": "grpc"}
		if svc := strings.TrimSpace(sbStr(grpcOpts["grpc-service-name"])); svc != "" {
			tr["service_name"] = svc
		}
		return tr
	case "h2", "http":
		h2Opts := toMap(n["h2-opts"])
		if h2Opts == nil {
			h2Opts = toMap(n["http-opts"])
		}
		tr := map[string]any{"type": "http"}
		if path := firstNonEmpty(sbStr(h2Opts["path"]), firstStringInAny(h2Opts["path"])); path != "" {
			tr["path"] = path
		}
		if host := toStringList(h2Opts["host"]); len(host) > 0 {
			tr["host"] = host
		}
		return tr
	case "httpupgrade":
		opts := toMap(n["ws-opts"])
		tr := map[string]any{"type": "httpupgrade"}
		if path := strings.TrimSpace(sbStr(opts["path"])); path != "" {
			tr["path"] = path
		}
		if hdrs := toMap(opts["headers"]); len(hdrs) > 0 {
			if host := strings.TrimSpace(sbStr(hdrs["Host"])); host != "" {
				tr["host"] = host
			}
		}
		return tr
	default:
		return nil
	}
}

func formatSingBoxPluginOpts(plugin string, opts map[string]any) string {
	if len(opts) == 0 {
		return ""
	}
	if plugin == "obfs-local" {
		var parts []string
		if mode := strings.TrimSpace(sbStr(opts["mode"])); mode != "" {
			parts = append(parts, "obfs="+mode)
		}
		if host := strings.TrimSpace(sbStr(opts["host"])); host != "" {
			parts = append(parts, "obfs-host="+host)
		}
		return strings.Join(parts, ";")
	}
	var parts []string
	for _, k := range sortedMapKeys(opts) {
		v := opts[k]
		if b, ok := v.(bool); ok {
			if b {
				parts = append(parts, k)
			}
			continue
		}
		if s := strings.TrimSpace(sbStr(v)); s != "" {
			parts = append(parts, k+"="+s)
		}
	}
	return strings.Join(parts, ";")
}

var mbpsDigitsRe = regexp.MustCompile(`(\d+)`)

func parseMbpsValue(raw any) int {
	switch v := raw.(type) {
	case int:
		return v
	case float64:
		return int(v)
	case string:
		m := mbpsDigitsRe.FindStringSubmatch(v)
		if len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil {
				return n
			}
		}
	}
	return 0
}

func parseSingBoxServerPorts(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			out = append(out, strings.Replace(part, "-", ":", 1))
		} else {
			out = append(out, part+":"+part)
		}
	}
	return out
}

func ensureCIDRPrefix(raw string, bits int) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "/") {
		return raw
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return fmt.Sprintf("%s/%d", raw, bits)
	}
	return raw
}

func compileSingBoxGroups(
	rawGroups []map[string]any,
	nodes []map[string]any,
	providerNodes map[string][]string,
	validNodeTags map[string]bool,
	nodeTypeByTag map[string]string,
	skippedNames map[string]bool,
	report *SingBoxCompileReport,
) ([]map[string]any, map[string]bool) {
	validGroupTags := map[string]bool{}
	for _, g := range rawGroups {
		if name := strings.TrimSpace(sbStr(g["name"])); name != "" {
			validGroupTags[name] = true
		}
	}
	allNodeNames := make([]string, 0, len(nodes))
	allRawNodeNames := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if name := strings.TrimSpace(sbStr(n["name"])); name != "" {
			allRawNodeNames = append(allRawNodeNames, name)
			if validNodeTags[name] {
				allNodeNames = append(allNodeNames, name)
			}
		}
	}

	out := make([]map[string]any, 0, len(rawGroups))
	for _, g := range rawGroups {
		name := strings.TrimSpace(sbStr(g["name"]))
		typ := strings.ToLower(strings.TrimSpace(sbStr(g["type"])))
		if name == "" {
			continue
		}
		explicitProxies := toStringList(g["proxies"])
		for _, ep := range explicitProxies {
			upper := strings.ToUpper(strings.TrimSpace(ep))
			if upper == "REJECT" || upper == "REJECT-DROP" {
				report.BlockingErrors = append(report.BlockingErrors, fmt.Sprintf("group %q includes %s action member which cannot be faithfully represented in sing-box selector", name, upper))
			}
		}
		members := resolveGroupMembers(g, allNodeNames, providerNodes, validNodeTags, validGroupTags, nodeTypeByTag, skippedNames)
		rawMembersCount := countRawGroupCandidates(g, allRawNodeNames, providerNodes, validNodeTags, validGroupTags, nodeTypeByTag, skippedNames)
		if len(members) == 0 {
			if rawMembersCount > 0 || len(explicitProxies) > 0 {
				report.BlockingErrors = append(report.BlockingErrors, fmt.Sprintf("group %q lost all compatible members during sing-box compilation", name))
			} else {
				report.Warnings = append(report.Warnings, fmt.Sprintf("group %q had no matching nodes in source config; fell back to DIRECT", name))
			}
			members = []string{"DIRECT"}
		}
		urlVal := firstNonEmpty(sbStr(g["url"]), "https://www.gstatic.com/generate_204")
		intervalVal := formatSingBoxDuration(g["interval"], "300s")

		switch typ {
		case "select":
			out = append(out, map[string]any{
				"type":                        "selector",
				"tag":                         name,
				"outbounds":                   members,
				"interrupt_exist_connections": false,
			})
		case "url-test", "urltest":
			entry := map[string]any{
				"type":      "urltest",
				"tag":       name,
				"outbounds": members,
				"url":       urlVal,
				"interval":  intervalVal,
			}
			if tol := intMapValue(g, "tolerance", 0); tol > 0 {
				entry["tolerance"] = tol
			}
			out = append(out, entry)
		case "fallback":
			out = append(out, map[string]any{
				"type":      "urltest",
				"tag":       name,
				"outbounds": members,
				"url":       urlVal,
				"interval":  intervalVal,
				"fallback": map[string]any{
					"enabled":   true,
					"max_delay": "2s",
				},
			})
		case "load-balance", "loadbalance":
			strategy := strings.ToLower(strings.TrimSpace(sbStr(g["strategy"])))
			switch strategy {
			case "round-robin", "consistent-hashing", "sticky-sessions":
			default:
				strategy = "consistent-hashing"
			}
			out = append(out, map[string]any{
				"type":      "loadbalance",
				"tag":       name,
				"outbounds": members,
				"url":       urlVal,
				"interval":  intervalVal,
				"strategy":  strategy,
			})
		case "smart":
			report.DegradedGroups = append(report.DegradedGroups, fmt.Sprintf("%s (smart -> urltest)", name))
			out = append(out, map[string]any{
				"type":      "urltest",
				"tag":       name,
				"outbounds": members,
				"url":       urlVal,
				"interval":  intervalVal,
			})
		default:
			report.DegradedGroups = append(report.DegradedGroups, fmt.Sprintf("%s (%s -> selector)", name, typ))
			out = append(out, map[string]any{
				"type":      "selector",
				"tag":       name,
				"outbounds": members,
			})
		}
	}
	return out, validGroupTags
}

func resolveGroupMembers(
	g map[string]any,
	allNodeNames []string,
	providerNodes map[string][]string,
	validNodeTags map[string]bool,
	validGroupTags map[string]bool,
	nodeTypeByTag map[string]string,
	skippedNames map[string]bool,
) []string {
	seen := map[string]bool{}
	var candidates []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] || skippedNames[s] {
			return
		}
		if s == "REJECT" || s == "REJECT-DROP" || s == "PASS" || s == "COMPATIBLE" {
			return
		}
		if s != "DIRECT" && !validNodeTags[s] && !validGroupTags[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}

	for _, name := range toStringList(g["proxies"]) {
		add(name)
	}

	var dynamic []string
	dynamicSeen := map[string]bool{}
	addDyn := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || dynamicSeen[s] || skippedNames[s] || !validNodeTags[s] {
			return
		}
		dynamicSeen[s] = true
		dynamic = append(dynamic, s)
	}
	if boolMapValue(g, "include-all", false) || boolMapValue(g, "include-all-proxies", false) || boolMapValue(g, "include-all-providers", false) {
		for _, n := range allNodeNames {
			addDyn(n)
		}
	}
	for _, prov := range toStringList(g["use"]) {
		for _, n := range providerNodes[prov] {
			addDyn(n)
		}
	}

	filterExpr := strings.TrimSpace(sbStr(g["filter"]))
	excludeExpr := strings.TrimSpace(sbStr(g["exclude-filter"]))
	excludeTypes := map[string]bool{}
	if et := strings.TrimSpace(sbStr(g["exclude-type"])); et != "" {
		for _, part := range strings.Split(et, "|") {
			excludeTypes[strings.ToLower(strings.TrimSpace(part))] = true
		}
	}

	for _, name := range dynamic {
		if len(excludeTypes) > 0 && excludeTypes[strings.ToLower(nodeTypeByTag[name])] {
			continue
		}
		if filterExpr != "" && !pcreMatch(filterExpr, name) {
			continue
		}
		if excludeExpr != "" && pcreMatch(excludeExpr, name) {
			continue
		}
		add(name)
	}
	return candidates
}

// countRawGroupCandidates counts how many members Mihomo itself would include
// in group g before unsupported Sing-Box nodes are dropped, so compilation can
// distinguish genuinely empty dynamic filter groups from groups emptied by
// skipped/unsupported protocols.
func countRawGroupCandidates(
	g map[string]any,
	allRawNodeNames []string,
	providerNodes map[string][]string,
	validNodeTags map[string]bool,
	validGroupTags map[string]bool,
	nodeTypeByTag map[string]string,
	skippedNames map[string]bool,
) int {
	seen := map[string]bool{}
	count := 0
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		upper := strings.ToUpper(s)
		if upper == "PASS" || upper == "COMPATIBLE" {
			return
		}
		if upper == "DIRECT" || upper == "REJECT" || upper == "REJECT-DROP" || validNodeTags[s] || validGroupTags[s] || skippedNames[s] {
			seen[s] = true
			count++
		}
	}
	for _, name := range toStringList(g["proxies"]) {
		add(name)
	}
	var dynamic []string
	dynamicSeen := map[string]bool{}
	addDyn := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || dynamicSeen[s] {
			return
		}
		if validNodeTags[s] || skippedNames[s] {
			dynamicSeen[s] = true
			dynamic = append(dynamic, s)
		}
	}
	if boolMapValue(g, "include-all", false) || boolMapValue(g, "include-all-proxies", false) || boolMapValue(g, "include-all-providers", false) {
		for _, n := range allRawNodeNames {
			addDyn(n)
		}
	}
	for _, prov := range toStringList(g["use"]) {
		for _, n := range providerNodes[prov] {
			addDyn(n)
		}
	}
	filterExpr := strings.TrimSpace(sbStr(g["filter"]))
	excludeExpr := strings.TrimSpace(sbStr(g["exclude-filter"]))
	excludeTypes := map[string]bool{}
	if et := strings.TrimSpace(sbStr(g["exclude-type"])); et != "" {
		for _, part := range strings.Split(et, "|") {
			excludeTypes[strings.ToLower(strings.TrimSpace(part))] = true
		}
	}
	for _, name := range dynamic {
		if len(excludeTypes) > 0 && excludeTypes[strings.ToLower(nodeTypeByTag[name])] {
			continue
		}
		if filterExpr != "" && !pcreMatch(filterExpr, name) {
			continue
		}
		if excludeExpr != "" && pcreMatch(excludeExpr, name) {
			continue
		}
		add(name)
	}
	return count
}

// pcreMatch evaluates Mihomo PCRE expressions (including lookahead/lookbehind)
// via pure-Go regexp2 with a 50ms timeout guard against catastrophic backtracking.
func pcreMatch(pattern, input string) bool {
	parts := strings.Split(pattern, "`")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		re, err := regexp2.Compile(part, regexp2.None)
		if err != nil {
			continue
		}
		re.MatchTimeout = 50 * time.Millisecond
		matched, err := re.MatchString(input)
		if err == nil && matched {
			return true
		}
	}
	return false
}

func formatSingBoxDuration(raw any, fallback string) string {
	switch v := raw.(type) {
	case int:
		if v > 0 {
			return fmt.Sprintf("%ds", v)
		}
	case float64:
		if v > 0 {
			return fmt.Sprintf("%ds", int(v))
		}
	case string:
		v = strings.TrimSpace(v)
		if v == "" {
			return fallback
		}
		if _, err := strconv.Atoi(v); err == nil {
			return v + "s"
		}
		return v
	}
	return fallback
}

func toMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func toMapSlice(v any) []map[string]any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func toStringList(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(sbStr(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	}
	return nil
}

func toIntSlice(v any) []int {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(arr))
	for _, item := range arr {
		switch n := item.(type) {
		case int:
			out = append(out, n)
		case float64:
			out = append(out, int(n))
		}
	}
	return out
}

func sbStr(v any) string {
	if v == nil {
		return ""
	}
	return fmtAny(v)
}

func firstStringInAny(v any) string {
	list := toStringList(v)
	if len(list) > 0 {
		return list[0]
	}
	return ""
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
