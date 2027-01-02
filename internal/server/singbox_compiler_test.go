package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingBoxCompilerFullProtocolsLoadBalancePCRERuleSetsAndModes(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		FakeIPRangeV4:     "28.0.0.0/8",
		FakeIPRangeV6:     "f2b0::/18",
		ProxyCore:         "singbox",
		MosDNSEnabled:     true,
	}
	cfg.defaults()

	// Seed a synthetic subscription provider covering all mainstream protocols + unsupported SSR + PCRE test names.
	providerYAML := `proxies:
  - name: "香港IEPL-01"
    type: ss
    server: hk1.example.com
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "cGFzc3dvcmQxMjM0NTY3OA=="
    udp: true
    udp-over-tcp: true
  - name: "深圳中转-台湾"
    type: vmess
    server: tw1.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: tw1.example.com
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: tw1.example.com
  - name: "美国VLESS-Reality"
    type: vless
    server: us1.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    flow: xtls-rprx-vision
    tls: true
    servername: www.example.com
    client-fingerprint: chrome
    packet-encoding: xudp
    reality-opts:
      public-key: "pubKeyExample1234567890"
      short-id: "01ab"
  - name: "日本Trojan"
    type: trojan
    server: jp1.example.com
    port: 443
    password: secret-password
    sni: jp1.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: gun
  - name: "新加坡Hy2"
    type: hysteria2
    server: sg1.example.com
    port: 443
    ports: 20000-30000
    password: hy2-password
    up: "50 Mbps"
    down: "200 Mbps"
    obfs: salamander
    obfs-password: obfs-secret
    sni: sg1.example.com
  - name: "韩国TUIC"
    type: tuic
    server: kr1.example.com
    port: 8443
    uuid: 33333333-3333-3333-3333-333333333333
    password: tuic-password
    congestion-controller: bbr
    udp-relay-mode: native
    sni: kr1.example.com
    alpn: [h3]
  - name: "香港WG"
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.77.0.2/32
    private-key: "privkey=="
    public-key: "pubkey=="
    reserved: [1, 2, 3]
    mtu: 1420
  - name: "美国AnyTLS"
    type: anytls
    server: any.example.com
    port: 443
    password: any-password
    sni: any.example.com
    client-fingerprint: firefox
  - name: "链式出口"
    type: socks5
    server: chain.example.com
    port: 1080
    username: u
    password: p
    dialer-proxy: "香港IEPL-01"
  - name: "老旧SSR节点"
    type: ssr
    server: old.example.com
    port: 8388
    cipher: aes-256-cfb
    password: old
    protocol: origin
    obfs: plain
`
	provPath := filepath.Join(a.DataDir, "configs/mihomo/proxy_providers/sub1.yaml")
	if err := os.MkdirAll(filepath.Dir(provPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(provPath, []byte(providerYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed a classical YAML rule-provider locally so converter emits a v3 source rule-set JSON.
	rulePath := filepath.Join(a.DataDir, "configs/mihomo/rules/bilibili.yaml")
	if err := os.MkdirAll(filepath.Dir(rulePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulePath, []byte("payload:\n  - DOMAIN-SUFFIX,bilibili.com\n  - DOMAIN-KEYWORD,biliapi\n  - IP-CIDR,1.2.3.0/24,no-resolve\n  - DOMAIN,www.b23.tv\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listPath := filepath.Join(a.DataDir, "configs/mihomo/rules/scholar.list")
	if err := os.WriteFile(listPath, []byte("# comment\nDOMAIN-SUFFIX,arxiv.org\nDOMAIN-SUFFIX,ieee.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	mihomoYAML := `
mode: rule
log-level: warning
interface-name: eth0
ipv6: true
port: 7890
socks-port: 7891
mixed-port: 7892
redir-port: 7877
tproxy-port: 7896
routing-mark: 255
external-controller: :9090
secret: "shared-secret-xyz"
dns:
  enable: true
  listen: 0.0.0.0:6666
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  fake-ip-range6: f2b0::/18
proxy-providers:
  sub1:
    type: http
    url: https://example.com/sub.yaml
    path: ./proxy_providers/sub1.yaml
proxy-groups:
  - name: Proxies
    type: select
    proxies: [HK, LB-RR, LB-CH, LB-SS, FB, SmartGroup, Direct]
  - name: HK
    type: url-test
    include-all: true
    filter: "^(?=.*(?<!深)(港|HK|(?i)Hong))(?!(.*(台|本|坡|美))).*$"
    url: https://www.gstatic.com/generate_204
    interval: 30
    tolerance: 20
  - name: LB-RR
    type: load-balance
    strategy: round-robin
    proxies: ["香港IEPL-01", "美国VLESS-Reality", "老旧SSR节点"]
  - name: LB-CH
    type: load-balance
    strategy: consistent-hashing
    proxies: ["香港IEPL-01", "日本Trojan"]
  - name: LB-SS
    type: load-balance
    strategy: sticky-sessions
    proxies: ["新加坡Hy2", "韩国TUIC"]
  - name: FB
    type: fallback
    proxies: ["美国VLESS-Reality", "日本Trojan"]
  - name: SmartGroup
    type: smart
    proxies: ["美国AnyTLS", "新加坡Hy2"]
  - name: EmptyFilterGroup
    type: select
    include-all: true
    filter: "^NOMATCH_EVER$"
  - name: Direct
    type: select
    proxies: [DIRECT]
rule-providers:
  Google:
    type: http
    behavior: domain
    format: mrs
    url: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs
    path: ./rules/google.mrs
  Netflix:
    type: http
    behavior: domain
    format: mrs
    url: https://cdn.jsdelivr.net/gh/666OS/rules@refs/heads/release/mihomo/domain/Netflix.mrs
    path: ./rules/Netflix.mrs
  BiliBili:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/BiliBili/BiliBili_No_Resolve.yaml
    path: ./rules/bilibili.yaml
  GlobalScholar:
    type: http
    behavior: classical
    format: text
    url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/GlobalScholar/GlobalScholar.list
    path: ./rules/scholar.list
rules:
  - DST-PORT,123,DIRECT
  - RULE-SET,BiliBili,Direct,no-resolve
  - RULE-SET,GlobalScholar,Proxies
  - RULE-SET,Google,Proxies
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - MATCH,Proxies
`
	if err := os.WriteFile(filepath.Join(a.DataDir, mihomoActiveConfigRelPath), []byte(mihomoYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{WriteFiles: true})
	if err != nil {
		t.Fatalf("CompileMihomoToSingBox: %v", err)
	}

	// Verify SSR skipped & recorded cleanly, zero dangling references.
	if len(res.Report.SkippedNodes) != 1 || res.Report.SkippedNodes[0].Name != "老旧SSR节点" {
		t.Fatalf("expected SSR skipped cleanly, got %+v", res.Report.SkippedNodes)
	}
	if len(res.Report.DegradedGroups) != 1 || !strings.Contains(res.Report.DegradedGroups[0], "SmartGroup") {
		t.Fatalf("expected SmartGroup degradation recorded, got %+v", res.Report.DegradedGroups)
	}

	var doc map[string]any
	if err := json.Unmarshal(res.JSON, &doc); err != nil {
		t.Fatalf("invalid compiled JSON: %v", err)
	}

	// Verify Sing-Box uses upper half of shared FakeIP CIDR so old Mihomo FakeIPs bypass fakeip store lookup and get sniffed cleanly.
	if got := singboxUpperHalfCIDR("28.0.0.0/8"); got != "28.128.0.0/9" {
		t.Fatalf("singboxUpperHalfCIDR(28.0.0.0/8) = %q, want 28.128.0.0/9", got)
	}
	if got := singboxUpperHalfCIDR("f2b0::/18"); got != "f2b0:2000::/19" {
		t.Fatalf("singboxUpperHalfCIDR(f2b0::/18) = %q, want f2b0:2000::/19", got)
	}
	fakeIPServer := doc["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if fakeIPServer["inet4_range"] != "28.128.0.0/9" || fakeIPServer["inet6_range"] != "f2b0:2000::/19" {
		t.Fatalf("compiled fakeip server should use upper halves, got %+v", fakeIPServer)
	}

	// Verify legacy InboundOptions (sniff) are absent from inbounds and live in route.rules actions.
	inbounds := doc["inbounds"].([]any)
	for _, raw := range inbounds {
		ib := raw.(map[string]any)
		if _, hasSniff := ib["sniff"]; hasSniff {
			t.Fatalf("legacy sniff field found on inbound %+v", ib)
		}
	}

	// Verify WireGuard went into top-level endpoints.
	endpoints := doc["endpoints"].([]any)
	if len(endpoints) != 1 || endpoints[0].(map[string]any)["tag"] != "香港WG" {
		t.Fatalf("expected WireGuard in endpoints, got %+v", endpoints)
	}

	// Verify route.default_mark=255 and clash_api secret.
	route := doc["route"].(map[string]any)
	if int(route["default_mark"].(float64)) != 255 {
		t.Fatalf("default_mark = %v, want 255", route["default_mark"])
	}
	clashAPI := doc["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if clashAPI["secret"] != "shared-secret-xyz" || clashAPI["external_controller"] != ":9090" {
		t.Fatalf("unexpected clash_api: %+v", clashAPI)
	}

	// Verify outbounds: PCRE HK filter, load-balance strategies, fallback, smart->urltest, empty group -> DIRECT, SSR absent, detour set.
	byTag := map[string]map[string]any{}
	for _, raw := range doc["outbounds"].([]any) {
		m := raw.(map[string]any)
		byTag[m["tag"].(string)] = m
	}
	if _, exists := byTag["老旧SSR节点"]; exists {
		t.Fatal("unsupported SSR node leaked into outbounds")
	}
	hkOut := toStringSliceAny(byTag["HK"]["outbounds"])
	if strings.Join(hkOut, ",") != "香港IEPL-01,香港WG" {
		t.Fatalf("PCRE HK filter mismatch: got %v, want [香港IEPL-01 香港WG]", hkOut)
	}
	for _, tc := range []struct {
		tag      string
		strategy string
	}{
		{"LB-RR", "round-robin"},
		{"LB-CH", "consistent-hashing"},
		{"LB-SS", "sticky-sessions"},
	} {
		g := byTag[tc.tag]
		if g["type"] != "loadbalance" || g["strategy"] != tc.strategy {
			t.Fatalf("group %s = %+v, want loadbalance/%s", tc.tag, g, tc.strategy)
		}
		for _, member := range toStringSliceAny(g["outbounds"]) {
			if member == "老旧SSR节点" {
				t.Fatalf("dangling SSR ref in %s", tc.tag)
			}
		}
	}
	if fb := byTag["FB"]["fallback"].(map[string]any); byTag["FB"]["type"] != "urltest" || fb["enabled"] != true {
		t.Fatalf("unexpected fallback group: %+v", byTag["FB"])
	}
	if byTag["SmartGroup"]["type"] != "urltest" {
		t.Fatalf("expected smart degraded to urltest: %+v", byTag["SmartGroup"])
	}
	if emptyOut := toStringSliceAny(byTag["EmptyFilterGroup"]["outbounds"]); len(emptyOut) != 1 || emptyOut[0] != "DIRECT" {
		t.Fatalf("expected empty group fallback DIRECT, got %v", emptyOut)
	}
	if byTag["链式出口"]["detour"] != "香港IEPL-01" {
		t.Fatalf("expected dialer-proxy mapped to detour, got %+v", byTag["链式出口"])
	}

	// Verify .mrs -> .srs mapping and local v3 rule-set conversion.
	rsByTag := map[string]map[string]any{}
	for _, raw := range route["rule_set"].([]any) {
		m := raw.(map[string]any)
		rsByTag[m["tag"].(string)] = m
	}
	if gURL, _ := rsByTag["Google"]["url"].(string); !strings.HasSuffix(gURL, "/google.srs") || rsByTag["Google"]["format"] != "binary" {
		t.Fatalf("Google mrs->srs failed: %+v", rsByTag["Google"])
	}
	if nURL, _ := rsByTag["Netflix"]["url"].(string); !strings.HasSuffix(nURL, "/Netflix.srs") || !strings.Contains(nURL, "/singbox/") {
		t.Fatalf("Netflix 666OS mrs->srs failed: %+v", nURL)
	}
	if rsByTag["BiliBili"]["type"] != "local" || rsByTag["BiliBili"]["format"] != "source" {
		t.Fatalf("expected local source rule-set for BiliBili, got %+v", rsByTag["BiliBili"])
	}
	if rsByTag["GlobalScholar"]["type"] != "local" || rsByTag["GlobalScholar"]["format"] != "source" {
		t.Fatalf("expected local source rule-set for GlobalScholar, got %+v", rsByTag["GlobalScholar"])
	}
	biliJSON, err := os.ReadFile(filepath.Join(a.DataDir, "configs/singbox", rsByTag["BiliBili"]["path"].(string)))
	if err != nil {
		t.Fatalf("read generated BiliBili rule-set: %v", err)
	}
	if !strings.Contains(string(biliJSON), `"bilibili.com"`) || !strings.Contains(string(biliJSON), `"version": 3`) {
		t.Fatalf("unexpected BiliBili rule-set JSON: %s", biliJSON)
	}

	// Verify TUN mode omits default_mark & redir/tproxy, injects tun interface_name=singbox.
	cfg.LinuxProxyMode = "tun"
	cfg.EnableIPv6 = false
	tunRes, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{WriteFiles: false})
	if err != nil {
		t.Fatalf("compile TUN IPv4-only: %v", err)
	}
	var tunDoc map[string]any
	if err := json.Unmarshal(tunRes.JSON, &tunDoc); err != nil {
		t.Fatal(err)
	}
	if _, hasMark := tunDoc["route"].(map[string]any)["default_mark"]; hasMark {
		t.Fatal("TUN mode must omit route.default_mark")
	}
	foundTun := false
	for _, raw := range tunDoc["inbounds"].([]any) {
		ib := raw.(map[string]any)
		if ib["type"] == "tun" {
			foundTun = true
			if ib["interface_name"] != "singbox" || int(ib["mtu"].(float64)) != 1500 || ib["stack"] != "system" {
				t.Fatalf("unexpected TUN inbound: %+v", ib)
			}
		}
		if ib["type"] == "redirect" || ib["type"] == "tproxy" {
			t.Fatalf("unexpected transparent inbound in TUN mode: %+v", ib)
		}
	}
	if !foundTun {
		t.Fatal("missing tun inbound in TUN mode")
	}
}

func TestSingBoxCustomJSONNormalizationPreservesUserFile(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "singbox",
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	userDir := filepath.Join(a.DataDir, "configs/singbox/user_configs")
	if err := os.MkdirAll(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	userRel := "configs/singbox/user_configs/my.json"
	orig := `{"inbounds":[],"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"default_mark":1,"final":"DIRECT"},"experimental":{"clash_api":{"external_controller":":9090"}}}`
	if err := os.WriteFile(filepath.Join(a.DataDir, userRel), []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	a.setSingBoxConfigMode("custom")
	a.setSetting(singboxAppliedUserConfigKey, userRel)

	if err := a.prepareSingBoxRuntimeConfig(); err != nil {
		t.Fatalf("prepareSingBoxRuntimeConfig: %v", err)
	}

	// Original user file untouched.
	afterUser, _ := os.ReadFile(filepath.Join(a.DataDir, userRel))
	if string(afterUser) != orig {
		t.Fatalf("user custom JSON was mutated: %s", afterUser)
	}

	// Runtime copy normalized with default_mark=255, required inbounds, and shared secret.
	runtimeBytes, err := os.ReadFile(singboxRuntimeConfigPath(a.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	var rt map[string]any
	if err := json.Unmarshal(runtimeBytes, &rt); err != nil {
		t.Fatal(err)
	}
	if int(rt["route"].(map[string]any)["default_mark"].(float64)) != 255 {
		t.Fatalf("expected runtime default_mark normalized to 255, got %+v", rt["route"])
	}
	ports := map[int]string{}
	for _, raw := range rt["inbounds"].([]any) {
		ib := raw.(map[string]any)
		ports[int(ib["listen_port"].(float64))] = ib["type"].(string)
	}
	for port, typ := range map[int]string{6666: "direct", 7891: "socks", 7877: "redirect", 7896: "tproxy"} {
		if ports[port] != typ {
			t.Fatalf("missing normalized inbound port %d (%s): got %+v", port, typ, ports)
		}
	}
	secret := rt["experimental"].(map[string]any)["clash_api"].(map[string]any)["secret"].(string)
	if strings.TrimSpace(secret) == "" {
		t.Fatal("expected controller secret injected into custom Sing-Box runtime config")
	}
}

func toStringSliceAny(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestSingBoxCompilerCatchallRejectAndClashModes(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "singbox",
		MosDNSEnabled:     true,
	}
	cfg.defaults()

	// 1. MATCH,REJECT must emit a terminal reject action rule rather than falling back to DIRECT.
	res, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{
		SourceMihomoYAML: "rules:\n  - MATCH,REJECT\n",
	})
	if err != nil {
		t.Fatalf("CompileMihomoToSingBox(MATCH,REJECT): %v", err)
	}
	route := toMap(res.Doc["route"])
	rules, _ := route["rules"].([]any)
	if len(rules) == 0 {
		t.Fatal("expected non-empty route rules")
	}
	lastRule := toMap(rules[len(rules)-1])
	if lastRule["action"] != "reject" {
		t.Fatalf("expected terminal reject rule for MATCH,REJECT, got lastRule=%+v all=%+v", lastRule, rules)
	}

	// Verify clash_mode direct/global rules appear after hijack-dns/sniff/sniff-override-destination and before user/reject rules.
	directIdx, globalIdx := -1, -1
	for i, raw := range rules {
		rm := toMap(raw)
		if rm["clash_mode"] == "direct" && rm["outbound"] == "DIRECT" {
			directIdx = i
		}
		if rm["clash_mode"] == "global" && rm["outbound"] == "GLOBAL" {
			globalIdx = i
		}
	}
	if directIdx < 0 || globalIdx < 0 || directIdx >= len(rules)-1 || globalIdx >= len(rules)-1 {
		t.Fatalf("expected clash_mode direct/global rules before terminal reject, got directIdx=%d globalIdx=%d rules=%+v", directIdx, globalIdx, rules)
	}

	// Verify DNS direct mode rule exists before dns-fakeip rule.
	dnsRules, _ := toMap(res.Doc["dns"])["rules"].([]any)
	dnsDirectIdx, dnsFakeIdx := -1, -1
	for i, raw := range dnsRules {
		rm := toMap(raw)
		if rm["clash_mode"] == "direct" && rm["server"] == "dns-mosdns-local" {
			dnsDirectIdx = i
		}
		if rm["server"] == "dns-fakeip" {
			dnsFakeIdx = i
		}
	}
	if dnsDirectIdx < 0 || dnsFakeIdx < 0 || dnsDirectIdx > dnsFakeIdx {
		t.Fatalf("expected dns direct mode rule before dns-fakeip, got dnsDirectIdx=%d dnsFakeIdx=%d rules=%+v", dnsDirectIdx, dnsFakeIdx, dnsRules)
	}

	// Verify synthesized GLOBAL selector outbound exists.
	foundGlobal := false
	for _, raw := range res.Doc["outbounds"].([]any) {
		ob := toMap(raw)
		if ob["tag"] == "GLOBAL" && ob["type"] == "selector" {
			foundGlobal = true
		}
	}
	if !foundGlobal {
		t.Fatalf("expected synthesized GLOBAL selector outbound, got %+v", res.Doc["outbounds"])
	}

	// 2. MATCH,REJECT-DROP must emit terminal reject + method=drop.
	dropRes, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{
		SourceMihomoYAML: "rules:\n  - MATCH,REJECT-DROP\n",
	})
	if err != nil {
		t.Fatalf("CompileMihomoToSingBox(MATCH,REJECT-DROP): %v", err)
	}
	dropRules, _ := toMap(dropRes.Doc["route"])["rules"].([]any)
	dropLast := toMap(dropRules[len(dropRules)-1])
	if dropLast["action"] != "reject" || dropLast["method"] != "drop" {
		t.Fatalf("expected terminal reject+drop rule, got %+v", dropLast)
	}
}

func TestSingBoxCompilerStrictEquivalenceRejectionsAndVerifiedCacheReuse(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "singbox",
		MosDNSEnabled:     true,
	}
	cfg.defaults()

	// 1. Rule targeting unsupported SSR node must fail closed (never rewritten to DIRECT).
	unsupportedYAML := "proxies:\n  - {name: legacy, type: ssr, server: example.org, port: 1234}\nrules:\n  - DOMAIN,example.org,legacy\n  - MATCH,REJECT\n"
	if _, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{SourceMihomoYAML: unsupportedYAML}); err == nil {
		t.Fatal("expected rule targeting skipped SSR node to be rejected in strict mode")
	}
	// Preview mode returns report with CanSwitch=false and BlockingErrors without error.
	prev, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{SourceMihomoYAML: unsupportedYAML, AllowPreviewIncomplete: true})
	if err != nil {
		t.Fatalf("preview mode should not error: %v", err)
	}
	if prev.Report.CanSwitch || len(prev.Report.BlockingErrors) == 0 {
		t.Fatalf("expected preview CanSwitch=false and BlockingErrors non-empty, got %+v", prev.Report)
	}

	// 2. Non-empty Mihomo group whose nodes were ALL skipped must fail closed.
	emptiedGroupYAML := "proxies:\n  - {name: only-ssr, type: ssr, server: example.org, port: 1234}\nproxy-groups:\n  - {name: LegacyOnly, type: select, proxies: [only-ssr]}\nrules:\n  - MATCH,LegacyOnly\n"
	if _, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{SourceMihomoYAML: emptiedGroupYAML}); err == nil {
		t.Fatal("expected group emptied by skipped nodes to be rejected")
	}

	// 3. Group with REJECT member in proxies list must fail closed.
	rejectGroupYAML := "proxy-groups:\n  - {name: AdBlock, type: select, proxies: [REJECT, DIRECT]}\nrules:\n  - DOMAIN,ads.example.org,AdBlock\n  - MATCH,DIRECT\n"
	if _, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{SourceMihomoYAML: rejectGroupYAML}); err == nil {
		t.Fatal("expected group containing REJECT action member to be rejected")
	}

	// 4. Referenced RULE-SET missing locally and uncached must fail closed and NEVER write placeholder JSON.
	missingRSYAML := "rule-providers:\n  corp:\n    type: http\n    behavior: domain\n    path: ./absent.yaml\n    url: https://example.org/r.yaml\nrules:\n  - RULE-SET,corp,REJECT\n  - MATCH,DIRECT\n"
	if _, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{SourceMihomoYAML: missingRSYAML, WriteFiles: true}); err == nil {
		t.Fatal("expected missing required rule-set corp to fail closed")
	}
	if data, readErr := os.ReadFile(filepath.Join(a.DataDir, singboxRulesRelDir, "corp.json")); readErr == nil && strings.Contains(string(data), "__msf_empty_placeholder__") {
		t.Fatalf("missing rule-set wrote forbidden placeholder JSON: %s", data)
	}

	// 5. Verified cached rule-set on disk should be reused cleanly when source file is absent offline.
	if err := os.MkdirAll(filepath.Join(a.DataDir, singboxRulesRelDir), 0o755); err != nil {
		t.Fatal(err)
	}
	cachedJSON := "{\n  \"version\": 3,\n  \"rules\": [\n    {\"domain_suffix\": [\"corp.example.org\"]}\n  ]\n}\n"
	if err := os.WriteFile(filepath.Join(a.DataDir, singboxRulesRelDir, "corp.json"), []byte(cachedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	resCached, err := a.CompileMihomoToSingBox(context.Background(), cfg, SingBoxCompileOptions{SourceMihomoYAML: missingRSYAML, WriteFiles: true})
	if err != nil {
		t.Fatalf("expected verified cached corp.json to be reused cleanly, got: %v", err)
	}
	if !resCached.Report.CanSwitch {
		t.Fatalf("expected CanSwitch=true with verified cached rule-set, got %+v", resCached.Report)
	}
	foundCachedStat := false
	for _, st := range resCached.Report.RuleSets {
		if st.Tag == "corp" && st.Source == "verified_cache" && st.EffectiveCount > 0 {
			foundCachedStat = true
		}
	}
	if !foundCachedStat {
		t.Fatalf("expected corp rule-set stat with source=verified_cache, got %+v", resCached.Report.RuleSets)
	}
}
