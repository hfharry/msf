package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func writeFakeCoreBinary(t *testing.T, path, script string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestSwitchProxyCorePreflightFailureZeroDowntime(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateEnabled)

	// Fake mihomo that stays alive; fake sing-box whose `check` fails.
	mihomoBin := filepath.Join(a.DataDir, "data/binaries/mihomo/mihomo")
	singboxBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, mihomoBin, `if [ "$1" = "-t" ] || [ "$3" = "-t" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	writeFakeCoreBinary(t, singboxBin, `if [ "$1" = "check" ]; then echo "syntax error in config" >&2; exit 1; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)

	if err := os.MkdirAll(filepath.Join(a.DataDir, "configs/mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.DataDir, mihomoActiveConfigRelPath), []byte(a.renderMihomoYAML(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	a.Services.startupProbe = func(_, _ string) *startupProbe { return nil }
	st, err := a.Services.Start(context.Background(), "mihomo")
	if err != nil {
		t.Fatalf("start fake mihomo: %v", err)
	}
	t.Cleanup(func() {
		_, _ = a.Services.Stop(context.Background(), "mihomo")
		_, _ = a.Services.Stop(context.Background(), "singbox")
	})
	origPID := st.PID

	// Attempt hot switch to singbox; preflight MUST reject without stopping mihomo.
	autoInstall := false
	_, err = a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall})
	if err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("expected preflight error containing 'syntax error', got: %v", err)
	}
	after := a.Services.Status("mihomo")
	if !after.Running || after.PID != origPID {
		t.Fatalf("mihomo was interrupted on preflight failure: before=%d after=%+v", origPID, after)
	}
	if got := a.activeProxyCore(); got != "mihomo" {
		t.Fatalf("activeProxyCore = %q, want mihomo", got)
	}
}

func TestSwitchProxyCoreHotCutoverSelectionReplayAndMosDNSFlush(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateEnabled)

	// Shared mock :9090 controller tracking mode & selector states.
	var mu sync.Mutex
	mode := "direct"
	selected := map[string]string{"Proxies": "HK", "HK": "Node-A"}
	replayedPuts := map[string]string{}
	flushedPaths := []string{}

	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": mode})
		case r.Method == http.MethodPatch && r.URL.Path == "/configs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if m, ok := body["mode"].(string); ok {
				mode = m
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"Proxies": map[string]any{"type": "Selector", "now": selected["Proxies"], "all": []string{"HK", "DIRECT"}},
					"HK":      map[string]any{"type": "Selector", "now": selected["HK"], "all": []string{"Node-A", "Node-B"}},
				},
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			group := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			selected[group] = body["name"]
			replayedPuts[group] = body["name"]
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrlSrv.Close()
	a.setSetting("mihomo_controller_endpoint", ctrlSrv.URL)

	mosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		flushedPaths = append(flushedPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer mosSrv.Close()
	a.setSetting("mosdns_api_endpoint", mosSrv.URL)

	mihomoBin := filepath.Join(a.DataDir, "data/binaries/mihomo/mihomo")
	singboxBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, mihomoBin, `if [ "$1" = "-t" ] || [ "$3" = "-t" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	writeFakeCoreBinary(t, singboxBin, `if [ "$1" = "check" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)

	if err := os.MkdirAll(filepath.Join(a.DataDir, "configs/mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.DataDir, mihomoActiveConfigRelPath), []byte(a.renderMihomoYAML(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	a.Services.startupProbe = func(_, _ string) *startupProbe { return nil }
	if _, err := a.Services.Start(context.Background(), "mihomo"); err != nil {
		t.Fatalf("start fake mihomo: %v", err)
	}
	t.Cleanup(func() {
		_, _ = a.Services.Stop(context.Background(), "mihomo")
		_, _ = a.Services.Stop(context.Background(), "singbox")
	})

	// Hot-switch mihomo -> singbox.
	autoInstall := false
	res, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall})
	if err != nil {
		t.Fatalf("SwitchProxyCore(singbox): %v", err)
	}
	if res.PreviousCore != "mihomo" || res.ActiveCore != "singbox" || !res.Switched {
		t.Fatalf("unexpected switch result: %+v", res)
	}
	if a.activeProxyCore() != "singbox" {
		t.Fatalf("activeProxyCore = %q, want singbox", a.activeProxyCore())
	}
	if a.Services.Status("mihomo").Running || !a.Services.Status("singbox").Running {
		t.Fatalf("expected only singbox running: mihomo=%v singbox=%v", a.Services.Status("mihomo").Running, a.Services.Status("singbox").Running)
	}
	if a.setting(serviceDesiredKey("mihomo"), "") != "false" || a.setting(serviceDesiredKey("singbox"), "") != "true" {
		t.Fatalf("desired flags mismatch: mihomo=%q singbox=%q", a.setting(serviceDesiredKey("mihomo"), ""), a.setting(serviceDesiredKey("singbox"), ""))
	}
	if res.ReplayedMode != "direct" || res.ReplayedGroups["Proxies"] != "HK" || res.ReplayedGroups["HK"] != "Node-A" {
		t.Fatalf("selection replay mismatch: mode=%q groups=%+v", res.ReplayedMode, res.ReplayedGroups)
	}
	mu.Lock()
	gotFlushed := append([]string(nil), flushedPaths...)
	mu.Unlock()
	if !res.FlushedMosDNS || len(gotFlushed) < 2 {
		t.Fatalf("expected MosDNS caches flushed, flushed=%v paths=%v", res.FlushedMosDNS, gotFlushed)
	}

	// Switch back singbox -> mihomo.
	resBack, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "mihomo", AutoInstall: &autoInstall})
	if err != nil {
		t.Fatalf("SwitchProxyCore(mihomo): %v", err)
	}
	if resBack.ActiveCore != "mihomo" || !a.Services.Status("mihomo").Running || a.Services.Status("singbox").Running {
		t.Fatalf("switch back failed: res=%+v mihomo=%v singbox=%v", resBack, a.Services.Status("mihomo").Running, a.Services.Status("singbox").Running)
	}
}

func TestSwitchProxyCoreStartFailureAtomicRollback(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateEnabled)

	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": "rule"})
		case "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{}})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer ctrlSrv.Close()
	a.setSetting("mihomo_controller_endpoint", ctrlSrv.URL)

	mihomoBin := filepath.Join(a.DataDir, "data/binaries/mihomo/mihomo")
	singboxBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, mihomoBin, `if [ "$1" = "-t" ] || [ "$3" = "-t" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	// check passes, but `run` exits immediately simulating startup/bind crash.
	writeFakeCoreBinary(t, singboxBin, `if [ "$1" = "check" ]; then exit 0; fi; exit 1`)

	if err := os.MkdirAll(filepath.Join(a.DataDir, "configs/mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.DataDir, mihomoActiveConfigRelPath), []byte(a.renderMihomoYAML(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	a.Services.startupProbe = func(_, _ string) *startupProbe { return nil }
	if _, err := a.Services.Start(context.Background(), "mihomo"); err != nil {
		t.Fatalf("start fake mihomo: %v", err)
	}
	t.Cleanup(func() {
		_, _ = a.Services.Stop(context.Background(), "mihomo")
		_, _ = a.Services.Stop(context.Background(), "singbox")
	})

	autoInstall := false
	_, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error, got: %v", err)
	}
	if a.activeProxyCore() != "mihomo" {
		t.Fatalf("activeProxyCore after rollback = %q, want mihomo", a.activeProxyCore())
	}
	if !a.Services.Status("mihomo").Running || a.Services.Status("singbox").Running {
		t.Fatalf("expected mihomo restored running after rollback: mihomo=%v singbox=%v", a.Services.Status("mihomo").Running, a.Services.Status("singbox").Running)
	}
	if a.setting(serviceDesiredKey("mihomo"), "") != "true" || a.setting(serviceDesiredKey("singbox"), "") != "false" {
		t.Fatalf("desired flags not restored after rollback")
	}
}

func TestSwitchProxyCoreStoppedRuntimeDoesNotStartProcesses(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateStopped)

	singboxBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, singboxBin, `if [ "$1" = "check" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	if err := os.MkdirAll(filepath.Join(a.DataDir, "configs/mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.DataDir, mihomoActiveConfigRelPath), []byte(a.renderMihomoYAML(cfg)), 0o600); err != nil {
		t.Fatal(err)
	}

	autoInstall := false
	res, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall})
	if err != nil {
		t.Fatalf("SwitchProxyCore while stopped: %v", err)
	}
	if res.ActiveCore != "singbox" || a.activeProxyCore() != "singbox" {
		t.Fatalf("expected active core switched to singbox: %+v", res)
	}
	if a.Services.Status("singbox").Running || a.Services.Status("mihomo").Running {
		t.Fatal("stopped runtime must not start proxy cores during switch")
	}
}

func TestMihomoConfigMutationAutoRecompilesActiveSingBox(t *testing.T) {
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
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateEnabled)

	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/configs" {
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": "rule"})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ctrlSrv.Close()
	a.setSetting("mihomo_controller_endpoint", ctrlSrv.URL)

	singboxBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, singboxBin, `if [ "$1" = "check" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	if err := os.MkdirAll(filepath.Join(a.DataDir, "configs/mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	origYAML := a.renderMihomoYAML(cfg)
	if err := os.WriteFile(filepath.Join(a.DataDir, mihomoActiveConfigRelPath), []byte(origYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	a.Services.startupProbe = func(_, _ string) *startupProbe { return nil }
	if _, err := a.Services.Start(context.Background(), "singbox"); err != nil {
		t.Fatalf("start singbox: %v", err)
	}
	t.Cleanup(func() { _, _ = a.Services.Stop(context.Background(), "singbox") })

	restarted, err := a.applyMihomoConfigMutationWithRestart(context.Background(), false, true, func() error {
		updated := origYAML + "\nproxies:\n  - name: \"NewNode\"\n    type: socks5\n    server: 127.0.0.1\n    port: 10808\n"
		return a.writeTextFileDirect(mihomoActiveConfigRelPath, updated)
	})
	if err != nil {
		t.Fatalf("applyMihomoConfigMutationWithRestart while singbox active: %v", err)
	}
	if !restarted {
		t.Fatal("expected singbox to be restarted after config mutation")
	}
	compiled, err := os.ReadFile(singboxRuntimeConfigPath(a.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compiled), `"NewNode"`) {
		t.Fatalf("compiled sing-box runtime config missing NewNode:\n%s", compiled)
	}
}

func TestDualCoreStatusStopAndDBPersistenceRollback(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		EnableIPv6:        true,
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     true,
	}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	a.SetConfiguredRuntimeDesired(cfg)
	a.persistNetworkRuntimeDesired(runtimeStateEnabled)

	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": "rule"})
		case "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{}})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer ctrlSrv.Close()
	a.setSetting("mihomo_controller_endpoint", ctrlSrv.URL)

	mihomoBin := filepath.Join(a.DataDir, "data/binaries/mihomo/mihomo")
	singboxBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, mihomoBin, `if [ "$1" = "-t" ] || [ "$3" = "-t" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	writeFakeCoreBinary(t, singboxBin, `if [ "$1" = "check" ]; then exit 0; fi; trap 'exit 0' TERM; while true; do sleep 1; done`)
	if err := a.writeTextFileDirect(mihomoActiveConfigRelPath, a.renderMihomoYAML(cfg)); err != nil {
		t.Fatal(err)
	}
	a.Services.startupProbe = func(_, _ string) *startupProbe { return nil }
	if _, err := a.Services.Start(context.Background(), "mihomo"); err != nil {
		t.Fatalf("start fake mihomo: %v", err)
	}
	t.Cleanup(func() {
		_, _ = a.Services.Stop(context.Background(), "mihomo")
		_, _ = a.Services.Stop(context.Background(), "singbox")
	})

	// 1. Audit 05: Trigger DB persistence failure on proxy_core update -> must compensate & roll back to mihomo.
	if _, err := a.DB.Exec(`CREATE TRIGGER audit05_fail BEFORE UPDATE OF proxy_core ON system_setups BEGIN SELECT RAISE(ABORT,'synthetic db failure'); END`); err != nil {
		t.Fatal(err)
	}
	autoInstall := false
	_, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall})
	if err == nil || !strings.Contains(err.Error(), "synthetic db failure") || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected compensating rollback on DB failure, got: %v", err)
	}
	if a.activeProxyCore() != "mihomo" || !a.Services.Status("mihomo").Running || a.Services.Status("singbox").Running {
		t.Fatalf("DB failure did not roll back cleanly: db=%s mihomo=%v singbox=%v", a.activeProxyCore(), a.Services.Status("mihomo").Running, a.Services.Status("singbox").Running)
	}
	if _, err := a.DB.Exec(`DROP TRIGGER audit05_fail`); err != nil {
		t.Fatal(err)
	}

	// 2. Audit 04: Switch cleanly to singbox and verify /api/v1/proxy/core reports running=true, installed=true, supported=true.
	if _, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall}); err != nil {
		t.Fatalf("SwitchProxyCore(singbox): %v", err)
	}
	rec := httptest.NewRecorder()
	a.handleProxyCoreStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/proxy/core", nil))
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	sbRow := toMap(toMap(toMap(payload["data"])["cores"])["singbox"])
	if sbRow["running"] != true || sbRow["installed"] != true || sbRow["supported"] != true {
		t.Fatalf("Audit 04: singbox status mismatch: %+v", sbRow)
	}

	// 3. Audit 06: Local control socket delegates switch-core back to mihomo under the same ServiceManager.
	ctrlRes, err := RequestLocalProxyCoreSwitch(context.Background(), a.DataDir, SwitchProxyCoreRequest{Target: "mihomo", AutoInstall: &autoInstall})
	if err != nil {
		t.Fatalf("RequestLocalProxyCoreSwitch(mihomo): %v", err)
	}
	if ctrlRes.ActiveCore != "mihomo" || !a.Services.Status("mihomo").Running || a.Services.Status("singbox").Running {
		t.Fatalf("local control switch mismatch: res=%+v mihomo=%v singbox=%v", ctrlRes, a.Services.Status("mihomo").Running, a.Services.Status("singbox").Running)
	}
	a.Services.mu.Lock()
	ownsMihomo := a.Services.procs["mihomo"] != nil
	a.Services.mu.Unlock()
	if !ownsMihomo {
		t.Fatal("Audit 06: local control delegated switch must leave child owned by supervisor ServiceManager")
	}

	// Switch back to singbox, then verify Audit 03: performNetworkRuntimeAction("stop") stops singbox and clears desired.
	if _, err := a.SwitchProxyCore(context.Background(), SwitchProxyCoreRequest{Target: "singbox", AutoInstall: &autoInstall}); err != nil {
		t.Fatalf("SwitchProxyCore(singbox): %v", err)
	}
	if err := a.performNetworkRuntimeAction(context.Background(), "stop"); err != nil {
		t.Fatalf("performNetworkRuntimeAction(stop): %v", err)
	}
	if a.Services.Status("singbox").Running || a.setting(serviceDesiredKey("singbox"), "") == "true" {
		t.Fatalf("Audit 03: stop left singbox active: running=%v desired=%q", a.Services.Status("singbox").Running, a.setting(serviceDesiredKey("singbox"), ""))
	}
}
