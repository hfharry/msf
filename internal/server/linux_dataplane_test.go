package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMihomoRoutingMarkSeparatedFromTProxyAndLegacyCustomNormalizedAtRuntime(t *testing.T) {
	app := newTestApp(t)
	if err := app.EnsureBaseLayout(); err != nil {
		t.Fatal(err)
	}

	if got := renderMihomoTransparentProxyYAML(SetupConfig{LinuxProxyMode: "nft"}); !strings.Contains(got, "routing-mark: 255") {
		t.Fatalf("generated transparent proxy YAML must use routing-mark: 255, got:\n%s", got)
	}
	if got := renderMihomoTunYAML(SetupConfig{LinuxProxyMode: "tun"}); !strings.Contains(got, "mtu: 1500") {
		t.Fatalf("generated TUN YAML must explicitly set mtu: 1500, got:\n%s", got)
	}

	// Default template config.yaml uses routing-mark: 255.
	defaultCfg, err := os.ReadFile(filepath.Join(app.DataDir, mihomoActiveConfigRelPath))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(defaultCfg), "routing-mark: 255") {
		t.Fatalf("default mihomo template must use routing-mark: 255:\n%s", string(defaultCfg))
	}

	// Legacy generated config with routing-mark: 1 migrates cleanly to 255.
	legacyGenerated := strings.Replace(string(defaultCfg), "routing-mark: 255", "routing-mark: 1", 1)
	if err := os.WriteFile(filepath.Join(app.DataDir, mihomoActiveConfigRelPath), []byte(legacyGenerated), 0o644); err != nil {
		t.Fatal(err)
	}
	app.setMihomoConfigMode("generated")
	if err := app.migrateLegacyGeneratedMihomoRoutingMark(SetupConfig{LinuxProxyMode: "nft"}); err != nil {
		t.Fatalf("migrateLegacyGeneratedMihomoRoutingMark failed: %v", err)
	}
	afterMig, err := os.ReadFile(filepath.Join(app.DataDir, mihomoActiveConfigRelPath))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterMig), "routing-mark: 255") || strings.Contains(string(afterMig), "routing-mark: 1\n") {
		t.Fatalf("legacy generated mihomo config not migrated to 255:\n%s", string(afterMig))
	}

	// Custom user config with legacy routing-mark: 1 stays byte-identical on disk,
	// while prepareMihomoRuntimeConfig normalizes config.runtime.yaml to 255.
	app.setMihomoConfigMode("custom")
	customYAML := testMihomoConfigYAML("LegacyCustom")
	userRel := mihomoUserConfigsRelDir + "/legacy.yaml"
	if err := os.WriteFile(filepath.Join(app.DataDir, userRel), []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app.DataDir, mihomoActiveConfigRelPath), []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	app.setSetting(mihomoAppliedUserConfigKey, userRel)
	if err := app.migrateLegacyGeneratedMihomoRoutingMark(SetupConfig{LinuxProxyMode: "nft"}); err != nil {
		t.Fatal(err)
	}
	rawUser, _ := os.ReadFile(filepath.Join(app.DataDir, userRel))
	if string(rawUser) != customYAML {
		t.Fatal("custom user config file was mutated on disk")
	}
	if err := app.prepareMihomoRuntimeConfig(); err != nil {
		t.Fatalf("prepareMihomoRuntimeConfig failed: %v", err)
	}
	runtimeRaw, err := os.ReadFile(filepath.Join(app.DataDir, mihomoRuntimeConfigRelPath))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(runtimeRaw), "routing-mark: 255") {
		t.Fatalf("config.runtime.yaml should normalize legacy routing-mark: 1 -> 255:\n%s", string(runtimeRaw))
	}
	activeRaw, _ := os.ReadFile(filepath.Join(app.DataDir, mihomoActiveConfigRelPath))
	if string(activeRaw) != customYAML {
		t.Fatal("custom active config.yaml should remain untouched on disk")
	}
}

func TestRenderNFTIPv4OnlyGuardsBypassOrderingMSSAndAutoMergeSets(t *testing.T) {
	app := newTestApp(t)
	app.ensureChinaUDPBypassCache()

	// Write a custom chnroute_v4 with an unmasked host-bit CIDR + overlapping prefix.
	chnPath := filepath.Join(app.DataDir, "configs/network/chnroute_v4.txt")
	if err := os.MkdirAll(filepath.Dir(chnPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chnPath, []byte("1.2.3.4/24\n1.2.3.0/25\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dual := app.renderNFT(SetupConfig{SelectedInterface: "eth0", EnableIPv6: true, FakeIPRangeV4: "28.0.0.0/8", FakeIPRangeV6: "f2b0::/18"})
	for _, want := range []string{
		"100.64.0.0/10",
		"::/128",
		"::1/128",
		"ff00::/8",
		"broadcast",
		"auto-merge",
		"1.2.3.0/24",
		"meta mark 0xff return",
		"chain mangle-forward {",
		"type filter hook forward priority mangle; policy accept;",
		"tcp flags syn tcp option maxseg size set rt mtu",
		"udp dport { 67, 68, 546, 547 } return",
		"ip daddr @fake_ipv4 meta l4proto udp meta mark set 1 tproxy ip to :7896 accept",
		"ip6 daddr @fake_ipv6 meta l4proto udp meta mark set 1 tproxy ip6 to :7896 accept",
		"ip daddr @dns_ipv4 meta l4proto udp meta mark set 1 tproxy ip to :7896 accept",
		"ip6 daddr @dns_ipv6 meta l4proto udp meta mark set 1 tproxy ip6 to :7896 accept",
	} {
		if !strings.Contains(dual, want) {
			t.Errorf("dual-stack renderNFT missing %q", want)
		}
	}
	if strings.Contains(dual, "1.2.3.4/24") {
		t.Errorf("unmasked prefix 1.2.3.4/24 was not normalized via prefix.Masked()")
	}
	if strings.Contains(dual, "1.2.3.0/25") {
		t.Errorf("contained sub-prefix 1.2.3.0/25 should be collapsed into 1.2.3.0/24")
	}
	// Verify embedded chnroute_v4 renders in multiple gap-aligned add element chunks
	// to avoid nftables 1.0.6 EMSGSIZE on large inline sets.
	appEmbedded := newTestApp(t)
	appEmbedded.ensureChinaUDPBypassCache()
	dualEmbedded := appEmbedded.renderNFT(SetupConfig{SelectedInterface: "eth0", EnableIPv6: true, FakeIPRangeV4: "28.0.0.0/8", FakeIPRangeV6: "f2b0::/18"})
	if chunks := strings.Count(dualEmbedded, "add element inet msf china_udp_ipv4 {"); chunks < 10 {
		t.Errorf("expected >10 chunked add element commands for embedded chnroute_v4, got %d", chunks)
	}

	// Verify proxy-tproxy ordering: @fake_ipv4 and @dns_ipv4 MUST come BEFORE udp dport { 53 } and @game_udp_bypass.
	tproxyStart := strings.Index(dual, "chain proxy-tproxy {")
	tproxyEnd := strings.Index(dual[tproxyStart:], "\n  }")
	tproxyBlock := dual[tproxyStart : tproxyStart+tproxyEnd]
	idxFake := strings.Index(tproxyBlock, "@fake_ipv4")
	idxDNS := strings.Index(tproxyBlock, "@dns_ipv4")
	idxUDP53 := strings.Index(tproxyBlock, "udp dport { 53 }")
	idxGame := strings.Index(tproxyBlock, "@game_udp_bypass")
	if idxFake < 0 || idxDNS < 0 || idxUDP53 < 0 || idxGame < 0 {
		t.Fatalf("missing expected rules in proxy-tproxy:\n%s", tproxyBlock)
	}
	if idxFake >= idxGame {
		t.Errorf("@fake_ipv4 (%d) must appear before @game_udp_bypass (%d) in proxy-tproxy", idxFake, idxGame)
	}
	if idxDNS >= idxUDP53 {
		t.Errorf("@dns_ipv4 (%d) must appear before udp dport { 53 } (%d) in proxy-tproxy", idxDNS, idxUDP53)
	}

	// When EnableIPv6 == false, catch-all rules in inet table must be guarded by meta nfproto ipv4.
	v4only := app.renderNFT(SetupConfig{SelectedInterface: "eth0", EnableIPv6: false, FakeIPRangeV4: "28.0.0.0/8", FakeIPRangeV6: "f2b0::/18"})
	if strings.Contains(v4only, "ip6 ") || strings.Contains(v4only, "local_ipv6") {
		t.Fatalf("IPv4-only renderNFT still contains ip6 references:\n%s", v4only)
	}
	for _, want := range []string{
		`meta nfproto ipv4 iifname { "lo", "eth0" } meta l4proto tcp redirect to :7877`,
		`meta nfproto ipv4 iifname { "lo", "eth0" } meta l4proto udp ct direction original goto proxy-tproxy`,
		`meta nfproto ipv4 meta l4proto udp ct direction original goto proxy-mark`,
		`ip daddr @fake_ipv4 meta l4proto udp meta mark set 1 tproxy ip to :7896 accept`,
		`meta l4proto udp meta mark set 1 tproxy to :7896 accept`,
	} {
		if !strings.Contains(v4only, want) {
			t.Errorf("IPv4-only renderNFT missing guard %q", want)
		}
	}
}

func TestLinuxSysctlSnapshotApplyAndRestore(t *testing.T) {
	app := newTestApp(t)
	procRoot := t.TempDir()
	oldRoot := linuxSysctlProcRoot
	linuxSysctlProcRoot = procRoot
	t.Cleanup(func() { linuxSysctlProcRoot = oldRoot })

	writeSysctl := func(rel, val string) {
		t.Helper()
		p := filepath.Join(procRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	readSysctl := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(procRoot, rel))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}

	writeSysctl("net/ipv4/ip_forward", "0")
	writeSysctl("net/ipv6/conf/all/forwarding", "0")
	writeSysctl("net/ipv6/conf/eth0/accept_ra", "1")
	writeSysctl("net/ipv4/conf/all/rp_filter", "1")
	writeSysctl("net/ipv4/conf/eth0/rp_filter", "1")
	writeSysctl("net/ipv4/conf/all/src_valid_mark", "1")

	cfg := SetupConfig{SelectedInterface: "eth0", EnableIPv6: true, LinuxProxyMode: "nft"}
	if err := app.applyLinuxGatewaySysctls(cfg); err != nil {
		t.Fatalf("applyLinuxGatewaySysctls failed: %v", err)
	}
	if got := readSysctl("net/ipv4/ip_forward"); got != "1" {
		t.Errorf("ip_forward=%q, want 1", got)
	}
	if got := readSysctl("net/ipv6/conf/eth0/accept_ra"); got != "2" {
		t.Errorf("eth0 accept_ra=%q, want 2", got)
	}
	if got := readSysctl("net/ipv6/conf/all/forwarding"); got != "1" {
		t.Errorf("ipv6 all.forwarding=%q, want 1", got)
	}
	// With src_valid_mark=1, rp_filter must be relaxed to 0 to prevent TProxy table 100 Martian drops.
	if got := readSysctl("net/ipv4/conf/all/rp_filter"); got != "0" {
		t.Errorf("all.rp_filter with src_valid_mark=1 = %q, want 0", got)
	}
	if got := readSysctl("net/ipv4/conf/eth0/rp_filter"); got != "0" {
		t.Errorf("eth0.rp_filter with src_valid_mark=1 = %q, want 0", got)
	}

	// Second apply must be idempotent and MUST NOT overwrite original backed-up "0"/"1" values.
	if err := app.applyLinuxGatewaySysctls(cfg); err != nil {
		t.Fatalf("second applyLinuxGatewaySysctls failed: %v", err)
	}
	backupPath := linuxSysctlBackupPath(app.DataDir)
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("missing sysctl backup: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("sysctl backup perm=%o, want 0600", info.Mode().Perm())
	}

	if err := restoreLinuxGatewaySysctls(app.DataDir); err != nil {
		t.Fatalf("restoreLinuxGatewaySysctls failed: %v", err)
	}
	if got := readSysctl("net/ipv4/ip_forward"); got != "0" {
		t.Errorf("restored ip_forward=%q, want 0", got)
	}
	if got := readSysctl("net/ipv6/conf/all/forwarding"); got != "0" {
		t.Errorf("restored ipv6 forwarding=%q, want 0", got)
	}
	if got := readSysctl("net/ipv6/conf/eth0/accept_ra"); got != "1" {
		t.Errorf("restored eth0 accept_ra=%q, want 1", got)
	}
	if got := readSysctl("net/ipv4/conf/all/rp_filter"); got != "1" {
		t.Errorf("restored all.rp_filter=%q, want 1", got)
	}
	if fileExists(backupPath) {
		t.Error("sysctl backup file should be removed after successful restore")
	}
}

func TestNetworkSettingsSkipKernelNFTWhenStoppedAndStructuredPutRefreshesWhenRunning(t *testing.T) {
	app := newTestApp(t)
	token := tokenForRole(t, app, "admin")
	cfg := SetupConfig{SelectedInterface: "eth0", LinuxProxyMode: "nft", EnableIPv6: false}
	cfg.defaults()
	if _, err := app.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}

	applyCalls := 0
	oldApply := applyNFTForSettingsRefresh
	applyNFTForSettingsRefresh = func(a *App, ctx context.Context) error {
		applyCalls++
		return nil
	}
	t.Cleanup(func() { applyNFTForSettingsRefresh = oldApply })

	// 1. Runtime stopped / mihomo not running -> must NOT call applyNFT or flip nftDesiredKey=true.
	app.persistNetworkRuntimeDesired(runtimeStateStopped)
	app.setSetting(nftDesiredKey, "false")
	res := requestJSON(t, app, http.MethodPut, "/api/v1/settings", token, map[string]any{
		"network.game_udp_bypass_ports": "22101,22109",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("PUT /settings status=%d body=%s", res.Code, res.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(res.Body.Bytes(), &body)
	if body["nft_refreshed"] == true || applyCalls != 0 {
		t.Fatalf("stopped runtime must not apply nft: calls=%d body=%s", applyCalls, res.Body.String())
	}
	if got := app.setting(nftDesiredKey, ""); got != "false" {
		t.Fatalf("stopped runtime must keep nftDesiredKey=false, got %q", got)
	}

	// 2. Runtime enabled + mihomo running -> PUT /settings/structured must trigger NFT refresh.
	app.persistNetworkRuntimeDesired(runtimeStateEnabled)
	spec, err := app.Services.spec("mihomo")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(spec.PIDFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spec.PIDFile, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Mark mihomo running using current test process PID so processAliveCross(pid) is true.
	if err := os.WriteFile(spec.PIDFile, []byte(strings.TrimSpace(intToString(os.Getpid()))), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(spec.PIDFile) })

	sRes := requestJSON(t, app, http.MethodPut, "/api/v1/settings/structured", token, map[string]any{
		"settings": map[string]any{
			"network.game_udp_bypass_ports": "22101,22111",
		},
	})
	if sRes.Code != http.StatusOK {
		t.Fatalf("PUT /settings/structured status=%d body=%s", sRes.Code, sRes.Body.String())
	}
	if applyCalls != 1 {
		t.Fatalf("PUT /settings/structured with running mihomo should refresh NFT once, got %d calls", applyCalls)
	}
}

func TestSplitNFTApplyBatchesBoundsElementLinesPerInvocation(t *testing.T) {
	app := newTestApp(t)
	app.ensureChinaUDPBypassCache()
	rendered := app.renderNFT(SetupConfig{SelectedInterface: "eth0", EnableIPv6: true, FakeIPRangeV4: "28.0.0.0/8", FakeIPRangeV6: "f2b0::/18"})
	totalElemLines := strings.Count(rendered, "\nadd element inet msf china_udp_ipv")
	if totalElemLines < 10 {
		t.Fatalf("expected >=10 add element lines in embedded renderNFT, got %d", totalElemLines)
	}
	baseBody, batches := splitNFTApplyBatches(rendered, nftMaxElementLinesPerBatch)
	if strings.Contains(baseBody, "add element inet msf china_udp_ipv") {
		t.Fatalf("baseBody should not contain china_udp add element lines")
	}
	if len(batches) < 5 {
		t.Fatalf("expected >=5 batches for embedded CN CIDRs, got %d", len(batches))
	}
	reassembled := 0
	for i, batch := range batches {
		lines := strings.Count(batch, "add element inet msf china_udp_ipv")
		if lines == 0 || lines > nftMaxElementLinesPerBatch {
			t.Fatalf("batch %d has %d add element lines, want 1..%d", i, lines, nftMaxElementLinesPerBatch)
		}
		reassembled += lines
	}
	if reassembled != totalElemLines {
		t.Fatalf("reassembled %d element lines, want %d", reassembled, totalElemLines)
	}
}

func intToString(v int) string {
	return json.Number(strings.TrimSpace(func() string {
		b, _ := json.Marshal(v)
		return string(b)
	}())).String()
}
