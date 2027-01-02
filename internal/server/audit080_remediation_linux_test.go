//go:build linux

package server

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func requireDualCoreLiveBinaries(t *testing.T) (mihomoBin, singboxBin, msfBin string) {
	t.Helper()
	if os.Getenv("MSF_TEST_DUAL_CORE_LIVE") != "1" {
		t.Skip("set MSF_TEST_DUAL_CORE_LIVE=1 to run real dual-core live E2E tests")
	}
	findBin := func(envKey string, fallbacks ...string) string {
		if p := strings.TrimSpace(os.Getenv(envKey)); p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
			t.Fatalf("%s=%q does not exist", envKey, p)
		}
		for _, fb := range fallbacks {
			if _, err := os.Stat(fb); err == nil {
				return fb
			}
		}
		return ""
	}
	mihomoBin = findBin("MSF_TEST_MIHOMO_BIN", "/usr/local/bin/mihomo", "/mihomo")
	singboxBin = findBin("MSF_TEST_SINGBOX_BIN", "/usr/local/bin/sing-box", "/sing-box")
	if mihomoBin == "" || singboxBin == "" {
		t.Fatalf("missing real proxy binaries: mihomo=%q singbox=%q", mihomoBin, singboxBin)
	}
	msfBin = findBin("MSF_TEST_MSF_BIN", "/usr/local/bin/msf", "/msf")
	return mihomoBin, singboxBin, msfBin
}

func newDualCoreLiveFixture(t *testing.T, mihomoBin, singboxBin string) (*App, SetupConfig) {
	t.Helper()
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "lo",
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		EnableIPv6:        true,
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateEnabled)

	for name, src := range map[string]string{"mihomo": mihomoBin, "singbox": singboxBin} {
		base := map[string]string{"mihomo": "mihomo", "singbox": "sing-box"}[name]
		dir := filepath.Join(a.DataDir, "data", "binaries", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(src, filepath.Join(dir, base)); err != nil {
			t.Fatal(err)
		}
	}
	return a, cfg
}

func TestAudit080RemediationCompilerStrictness(t *testing.T) {
	mihomoBin, singboxBin, _ := requireDualCoreLiveBinaries(t)
	a, cfg := newDualCoreLiveFixture(t, mihomoBin, singboxBin)
	ctx := context.Background()

	// 1. MATCH,REJECT must compile to an explicit terminal reject action rule.
	r, err := a.CompileMihomoToSingBox(ctx, cfg, SingBoxCompileOptions{
		SourceMihomoYAML: `rules: ["MATCH,REJECT"]`,
		WriteFiles:       true,
	})
	if err != nil {
		t.Fatalf("MATCH,REJECT compile failed: %v", err)
	}
	route := toMap(r.Doc["route"])
	rules, _ := route["rules"].([]any)
	if len(rules) == 0 {
		t.Fatalf("expected terminal reject rule, got empty route.rules")
	}
	last := toMap(rules[len(rules)-1])
	if sbStr(last["action"]) != "reject" {
		t.Fatalf("expected last route rule action=reject, got %+v", last)
	}

	// 2. Direct rule targeting an unsupported SSR node must fail closed.
	_, err = a.CompileMihomoToSingBox(ctx, cfg, SingBoxCompileOptions{
		SourceMihomoYAML: "proxies: [{name: legacy, type: ssr, server: example.org, port: 1234}]\nrules: [\"DOMAIN,example.org,legacy\",\"MATCH,REJECT\"]\n",
		WriteFiles:       true,
	})
	if err == nil {
		t.Fatal("expected unsupported SSR rule target to fail closed")
	}

	// 3. Missing offline required RULE-SET must fail closed without writing empty placeholder.
	_, err = a.CompileMihomoToSingBox(ctx, cfg, SingBoxCompileOptions{
		SourceMihomoYAML: "rule-providers: {corp: {type: http, behavior: domain, path: ./absent.yaml, url: http://127.0.0.1:1/r.yaml}}\nrules: [\"RULE-SET,corp,REJECT\",\"MATCH,DIRECT\"]\n",
		WriteFiles:       true,
	})
	if err == nil {
		t.Fatal("expected missing required RULE-SET to fail closed")
	}
	if data, readErr := os.ReadFile(filepath.Join(a.DataDir, singboxRulesRelDir, "corp.json")); readErr == nil && strings.Contains(string(data), "__msf_empty_placeholder__") {
		t.Fatal("placeholder file must never be emitted for missing rule-set")
	}

	// 4. Non-referenced SSR inside a multi-node group with valid sibling compiles with skipped_nodes warning.
	r4, err := a.CompileMihomoToSingBox(ctx, cfg, SingBoxCompileOptions{
		SourceMihomoYAML: "proxies:\n  - {name: legacy, type: ssr, server: example.org, port: 1234}\n  - {name: ok-node, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [legacy, ok-node]}\nrules: [\"MATCH,Proxy\"]\n",
		WriteFiles:       false,
	})
	if err != nil {
		t.Fatalf("multi-node group with skipped SSR sibling should compile: %v", err)
	}
	if len(r4.Report.SkippedNodes) != 1 {
		t.Fatalf("expected 1 skipped node, got %+v", r4.Report.SkippedNodes)
	}
}

func TestAudit080RemediationLiveDualCoreMatrix(t *testing.T) {
	mihomoBin, singboxBin, msfBin := requireDualCoreLiveBinaries(t)

	scenarios := []string{"normal", "status", "supervised", "persist", "stop", "reject", "direct", "custom"}
	if msfBin != "" {
		scenarios = append(scenarios, "cli")
	}

	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			a, _ := newDualCoreLiveFixture(t, mihomoBin, singboxBin)
			ctx := context.Background()

			mosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer mosSrv.Close()
			a.setSetting("mosdns_api_endpoint", mosSrv.URL)

			raw := "mixed-port: 7892\nmode: rule\nexternal-controller: 127.0.0.1:9090\nsecret: " + a.mihomoControllerSecret() + "\nrules: [\"MATCH,DIRECT\"]\n"
			if scenario == "reject" {
				raw = strings.Replace(raw, "MATCH,DIRECT", "MATCH,REJECT", 1)
			}
			if scenario == "direct" {
				raw = strings.Split(raw, "rules:")[0] + "rules: [\"IP-CIDR,127.0.0.1/32,REJECT,no-resolve\",\"MATCH,DIRECT\"]\n"
			}
			if err := a.writeTextFileDirect(mihomoActiveConfigRelPath, raw); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				for _, n := range []string{"mihomo", "singbox"} {
					_, _ = a.Services.Stop(ctx, n)
				}
			})

			if _, err := a.Services.Start(ctx, "mihomo"); err != nil {
				t.Fatalf("start mihomo: %v", err)
			}

			var hits atomic.Int32
			dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer dst.Close()

			send := func() bool {
				u, _ := url.Parse("http://127.0.0.1:7892")
				c := http.Client{
					Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
					Timeout:   2 * time.Second,
				}
				before := hits.Load()
				resp, err := c.Get(dst.URL)
				if err == nil {
					resp.Body.Close()
				}
				return hits.Load() > before
			}

			if scenario == "direct" {
				if err := a.setMihomoRuntimeMode("direct"); err != nil {
					t.Fatalf("setMihomoRuntimeMode(direct): %v", err)
				}
			}
			if scenario == "reject" || scenario == "direct" {
				if before := send(); before != (scenario == "direct") {
					t.Fatalf("mihomo control mismatch: before=%t want=%t", before, scenario == "direct")
				}
			}

			if scenario == "persist" {
				if _, err := a.DB.Exec(`CREATE TRIGGER audit_remed_fail BEFORE UPDATE OF proxy_core ON system_setups BEGIN SELECT RAISE(ABORT,'synthetic db failure'); END`); err != nil {
					t.Fatal(err)
				}
			}

			checkRecovery := func() {
				st := a.Services.Status("singbox")
				if st.PID <= 1 || !st.Running {
					t.Fatalf("singbox not running: %+v", st)
				}
				proc, err := os.FindProcess(st.PID)
				if err != nil {
					t.Fatal(err)
				}
				if err := proc.Kill(); err != nil {
					t.Fatal(err)
				}
				time.Sleep(5 * time.Second)
				next := a.Services.Status("singbox")
				a.Services.mu.Lock()
				owns := a.Services.procs["singbox"] != nil
				a.Services.mu.Unlock()
				served := send()
				if !served || !owns || next.PID <= 1 || next.PID == st.PID {
					t.Fatalf("5s recovery failed: oldPID=%d newPID=%d owns=%t served=%t", st.PID, next.PID, owns, served)
				}
			}

			if scenario == "cli" {
				cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				out, err := exec.CommandContext(cctx, msfBin, "switch-core", "--config", a.DataDir, "singbox").CombinedOutput()
				if err != nil {
					t.Fatalf("cli switch-core failed: %v output=%s", err, string(out))
				}
				a.Services.mu.Lock()
				watched := a.Services.procs["singbox"] != nil
				a.Services.mu.Unlock()
				if !watched {
					t.Fatalf("cli switch-core did not delegate to supervisor ServiceManager; output=%s", string(out))
				}
				checkRecovery()
				return
			}

			auto := false
			sw, err := a.SwitchProxyCore(ctx, SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &auto})
			if scenario == "persist" {
				if err == nil || !strings.Contains(err.Error(), "synthetic db failure") || !a.Services.Status("mihomo").Running || a.Services.Status("singbox").Running || a.activeProxyCore() != "mihomo" {
					t.Fatalf("persist rollback failed: err=%v db=%s mihomo=%t singbox=%t", err, a.activeProxyCore(), a.Services.Status("mihomo").Running, a.Services.Status("singbox").Running)
				}
				return
			}
			if err != nil {
				t.Fatalf("SwitchProxyCore(singbox): %v", err)
			}

			switch scenario {
			case "status":
				w := httptest.NewRecorder()
				a.handleProxyCoreStatus(w, httptest.NewRequest(http.MethodGet, "/api/v1/proxy/core", nil))
				var body map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				row := toMap(toMap(toMap(body["data"])["cores"])["singbox"])
				if row["running"] != true || row["installed"] != true || row["supported"] != true {
					t.Fatalf("singbox status row mismatch: %+v", row)
				}
			case "supervised":
				checkRecovery()
			case "stop":
				if err := a.performNetworkRuntimeAction(ctx, "stop"); err != nil {
					t.Fatalf("stop action failed: %v", err)
				}
				if a.Services.Status("singbox").Running || a.setting(serviceDesiredKey("singbox"), "") == "true" {
					t.Fatalf("singbox survived stop: running=%t desired=%q", a.Services.Status("singbox").Running, a.setting(serviceDesiredKey("singbox"), ""))
				}
			case "reject", "direct":
				if after := send(); after != (scenario == "direct") {
					t.Fatalf("singbox forwarding mismatch: after=%t want=%t mode=%s", after, scenario == "direct", sw.ReplayedMode)
				}
			case "custom":
				rel := singboxUserConfigsRelDir + "/custom.json"
				if err := os.MkdirAll(filepath.Join(a.DataDir, singboxUserConfigsRelDir), 0o700); err != nil {
					t.Fatal(err)
				}
				good, err := os.ReadFile(singboxRuntimeConfigPath(a.DataDir))
				if err != nil {
					t.Fatal(err)
				}
				if err := a.writeTextFileDirect(rel, string(good)); err != nil {
					t.Fatal(err)
				}
				a.setSingBoxConfigMode("custom")
				a.setSetting(singboxAppliedUserConfigKey, rel)
				if err := a.prepareSingBoxRuntimeConfig(); err != nil {
					t.Fatal(err)
				}
				if err := a.validateSingBoxRuntimeConfig(ctx); err != nil {
					t.Fatal(err)
				}
				if err := a.writeTextFileDirect(rel, `{"outbounds":[{"type":"nonexistent-test-protocol","tag":"fixture"}]}`); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodPost, "/", nil)
				a.applySingBoxUserConfigAndRespond(w, r, rel, true)
				time.Sleep(1500 * time.Millisecond)
				if w.Code == http.StatusOK || a.validateSingBoxRuntimeConfig(ctx) != nil || !a.Services.Status("singbox").Running {
					t.Fatalf("custom overwrite lost working config: status=%d runtimeErr=%v running=%t", w.Code, a.validateSingBoxRuntimeConfig(ctx), a.Services.Status("singbox").Running)
				}
			case "normal":
				if !send() {
					t.Fatal("normal singbox forwarding failed")
				}
				if _, err := a.SwitchProxyCore(ctx, SwitchProxyCoreRequest{Target: "mihomo", AutoInstall: &auto}); err != nil {
					t.Fatalf("roundtrip back to mihomo failed: %v", err)
				}
				if a.activeProxyCore() != "mihomo" || !send() {
					t.Fatalf("roundtrip mihomo failed: active=%s", a.activeProxyCore())
				}
			}
		})
	}
}

func TestAudit080RemediationBackupAndManifest(t *testing.T) {
	if os.Getenv("MSF_TEST_DUAL_CORE_LIVE") != "1" {
		t.Skip("set MSF_TEST_DUAL_CORE_LIVE=1 to run live remediation suite")
	}
	a := newTestApp(t)
	ctx := context.Background()

	// 1. 128 MiB + 1B cache.db excluded from backup & restores cleanly.
	sbDir := filepath.Join(a.DataDir, "configs", "singbox")
	if err := os.MkdirAll(sbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(sbDir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxRestoreSingleFileBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	a.setSetting("audit.marker", "before")
	zipPath := filepath.Join(a.DataDir, "backups", "sample.zip")
	if _, err := a.createFullBackupArchive(ctx, zipPath); err != nil {
		t.Fatalf("createFullBackupArchive: %v", err)
	}
	a.setSetting("audit.marker", "later")
	manual := "configs/mihomo/proxy_providers/msf_manual.yaml"
	if err := a.writeTextFileDirect(manual, "proxies: [{name: postBackupNode, type: http, server: example.org, port: 8080}]\n"); err != nil {
		t.Fatal(err)
	}
	if err := a.restoreConfigArchive(ctx, zipPath, "configs"); err != nil {
		t.Fatalf("restoreConfigArchive: %v", err)
	}
	if a.setting("audit.marker", "") != "before" {
		t.Fatalf("audit.marker not restored: %q", a.setting("audit.marker", ""))
	}
	if _, err := os.Stat(filepath.Join(a.DataDir, manual)); !os.IsNotExist(err) {
		t.Fatalf("post-backup manual provider survived clean-slate restore: %v", err)
	}

	// 2. Incomplete v2 manifest without database/msf.db rejected before publish.
	badZip := filepath.Join(a.DataDir, "incomplete.zip")
	zf, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	for k, v := range map[string]string{
		"manifest.json":               `{"format_version":2,"includes":["configs","database/msf.db"]}`,
		"configs/singbox/sample.json": `{}`,
	} {
		w, err := zw.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	_ = zw.Close()
	_ = zf.Close()
	if err := a.restoreConfigArchive(ctx, badZip, "configs"); err == nil {
		t.Fatal("expected incomplete v2 archive to fail")
	}
	if _, err := os.Stat(filepath.Join(a.DataDir, "configs/singbox/sample.json")); err == nil {
		t.Fatal("incomplete v2 archive published sample.json")
	}
	_ = fmt.Sprint("ok")
}
