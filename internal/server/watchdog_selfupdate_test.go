package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignalShutdownMarksServicesShuttingDownImmediately(t *testing.T) {
	app := newTestApp(t)
	app.SignalShutdown()
	app.Services.mu.Lock()
	shuttingDown := app.Services.shuttingDown
	app.Services.mu.Unlock()
	if !shuttingDown {
		t.Fatal("SignalShutdown must immediately mark ServiceManager.shuttingDown=true to prevent false crash restarts during HTTP drain")
	}
}

func TestRestoreConfiguredRuntimeSkipsNetworkOnCoreFailureAndSchedulesPreStartRetry(t *testing.T) {
	app := newTestApp(t)
	cfg := SetupConfig{
		SelectedInterface: "eth0",
		LinuxProxyMode:    "nft",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     false,
		AutoSetDNS:        false,
	}
	cfg.defaults()
	if err := app.EnsureBaseLayout(); err != nil {
		t.Fatal(err)
	}
	if err := app.writeGeneratedConfigs(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := app.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	app.SetConfiguredRuntimeDesired(cfg)
	app.Services.setDesired("mosdns", false)
	app.Services.setDesired("mihomo", true)
	defer app.Services.Shutdown(context.Background())

	var applyCalls atomic.Int32
	oldApply := applyPlatformNetwork
	applyPlatformNetwork = func(ctx context.Context, a *App, cfg SetupConfig) error {
		applyCalls.Add(1)
		return nil
	}
	t.Cleanup(func() { applyPlatformNetwork = oldApply })

	// mihomo binary is NOT installed -> StartEnabled fails before cmd.Start().
	report := app.RestoreConfiguredRuntime(context.Background())
	if len(report.Errors) == 0 {
		t.Fatal("expected RestoreConfiguredRuntime error when mihomo binary is missing")
	}
	if applyCalls.Load() != 0 {
		t.Fatalf("RestoreConfiguredRuntime must not apply platform network when required mihomo core failed to start; calls=%d", applyCalls.Load())
	}
	app.Services.mu.Lock()
	hasTimer := app.Services.restartTimers["mihomo"] != nil
	app.Services.mu.Unlock()
	if !hasTimer {
		t.Fatal("StartEnabled pre-start failure must schedule backoff retry timer when desired=true")
	}
}

func TestMihomoCrashRecoveryReplaysDirectMode(t *testing.T) {
	app := newTestApp(t)
	if err := app.EnsureBaseLayout(); err != nil {
		t.Fatal(err)
	}
	var patchedMode atomic.Value
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && r.URL.Path == "/configs" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if m, ok := body["mode"].(string); ok {
				patchedMode.Store(m)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer controller.Close()

	// Point mihomo external-controller to our test server.
	controllerAddr := strings.TrimPrefix(controller.URL, "http://")
	cfgYAML := "mode: rule\nexternal-controller: " + controllerAddr + "\n"
	if err := os.WriteFile(filepath.Join(app.DataDir, mihomoActiveConfigRelPath), []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	app.persistNetworkRuntimeDesired(runtimeStateDirect)

	app.afterServiceAutoRestart("mihomo")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := patchedMode.Load().(string); ok && v == "direct" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("afterServiceStart(mihomo) did not replay direct mode; got=%v", patchedMode.Load())
}

func TestWebSelfUpdatePreservesHostPortPrefixServiceNameAndReportsDetachedFailure(t *testing.T) {
	dataDir := t.TempDir()
	app, err := New(Options{
		DataDir:     dataDir,
		Version:     "0.7.0",
		ListenHost:  "127.0.0.1",
		ListenPort:  18443,
		ServiceName: "msf-gw",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	args := app.selfUpdateInstallArgs("/opt/custom")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--prefix /opt/custom",
		"--data-dir " + dataDir,
		"--service-name msf-gw",
		"--host 127.0.0.1",
		"--port 18443",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("selfUpdateInstallArgs missing %q in %q", want, joined)
		}
	}
	if got := app.daemonUnitName(); got != "msf-gw.service" {
		t.Errorf("daemonUnitName() = %q, want msf-gw.service", got)
	}

	// Simulate a detached systemd-run installer that failed and wrote last-install-error.json.
	app.setSelfUpdateState("restarting", "restarting", 97, "安装任务已启动", "", "info", "started")
	errPath := selfUpdateLastErrorPath(app.DataDir)
	if err := atomicWriteFile(errPath, []byte(`{"error":"install.sh exited 1: migrate failed","exit_code":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	state := app.selfUpdateState()
	if got := state["status"]; got != "failed" {
		t.Fatalf("selfUpdateState() status = %v, want failed when last-install-error.json exists", got)
	}
	if msg := strings.TrimSpace(fmtAny(state["error_message"])); !strings.Contains(msg, "migrate failed") {
		t.Fatalf("selfUpdateState() error_message = %q, want migrate failed", msg)
	}
}

func TestCleanupManagedLinuxNetworkWithDataDirRestoresResolvConfAndSysctl(t *testing.T) {
	app := newTestApp(t)
	resolvDir := t.TempDir()
	resolvPath := filepath.Join(resolvDir, "resolv.conf")
	origResolv := "nameserver 192.168.1.1\n"
	if err := os.WriteFile(resolvPath, []byte(origResolv), 0o644); err != nil {
		t.Fatal(err)
	}
	oldResolv := linuxResolvConfPath
	linuxResolvConfPath = resolvPath
	t.Cleanup(func() { linuxResolvConfPath = oldResolv })

	procRoot := t.TempDir()
	oldProc := linuxSysctlProcRoot
	linuxSysctlProcRoot = procRoot
	t.Cleanup(func() { linuxSysctlProcRoot = oldProc })
	ipFwd := filepath.Join(procRoot, "net/ipv4/ip_forward")
	if err := os.MkdirAll(filepath.Dir(ipFwd), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ipFwd, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := SetupConfig{AutoSetDNS: true, MosDNSEnabled: true, DNSOn: "127.0.0.1", DNSOff: "223.5.5.5"}
	if err := applyLinuxSystemDNSToPath(app.DataDir, resolvPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := app.applyLinuxGatewaySysctls(cfg); err != nil {
		t.Fatal(err)
	}

	noopRunner := func(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
		return nil, nil
	}
	if err := cleanupManagedLinuxNetworkWithDataDirAndRunner(context.Background(), app.DataDir, noopRunner); err != nil {
		t.Fatalf("cleanupManagedLinuxNetworkWithDataDirAndRunner failed: %v", err)
	}
	gotResolv, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotResolv) != origResolv {
		t.Errorf("resolv.conf = %q, want restored %q", string(gotResolv), origResolv)
	}
	gotFwd, err := os.ReadFile(ipFwd)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gotFwd)) != "0" {
		t.Errorf("ip_forward = %q, want restored 0", strings.TrimSpace(string(gotFwd)))
	}
}
