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

func TestSettingsPutRollbackPreservesCacheAndToken(t *testing.T) {
	app := newTestApp(t)
	app.setSetting("network.china_udp_bypass", "true")
	if err := app.saveGitHubToken("test-initial-token"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER fail_setting BEFORE INSERT ON settings
		WHEN NEW.key='network.china_udp_bypass' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "test-replacement-token"} {
		w := httptest.NewRecorder()
		app.handleSettingsPut(w, httptest.NewRequest("PUT", "/", strings.NewReader(
			`{"network.china_udp_bypass":"false","other":"new","github_token":"`+token+`"}`)))
		if w.Code < 400 || app.setting("network.china_udp_bypass", "") != "true" || !app.chinaUDPBypassEnabled() ||
			app.setting("other", "") != "" || app.githubToken() != "test-initial-token" {
			t.Fatalf("failed save changed settings or returned success: status %d", w.Code)
		}
	}
}

func TestNetworkSettingsSkippedRefresh(t *testing.T) {
	app := newTestApp(t)
	w := httptest.NewRecorder()
	app.handleSettingsPut(w, httptest.NewRequest("PUT", "/", strings.NewReader(`{"network.china_udp_bypass":"false"}`)))
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || result["nft_refreshed"] != false || result["success"] != true || app.chinaUDPBypassEnabled() {
		t.Fatalf("unexpected save response: %s", w.Body.String())
	}
}

func TestRuleRenameRejectedRestoresPrevious(t *testing.T) {
	app := newTestApp(t)
	var active, rejected atomic.Bool
	active.Store(true)
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plugins/cuscn/config/old":
			active.Store(r.Method != http.MethodDelete)
		case "/plugins/cuscn/config/new":
			if r.Method == http.MethodPut {
				rejected.Store(true)
				http.Error(w, "fixture", http.StatusServiceUnavailable)
				return
			}
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer controller.Close()
	app.setSetting("mosdns_api_endpoint", controller.URL)
	markMosDNSRunningForTest(t, app)
	before := mosDNSRuleSource{ID: "rename-fixture", Name: "old", SourceType: "srs", Type: "cuscn", Enabled: true, Files: "srs/old.srs"}
	before.ConfigPath = mosDNSRuleSourceConfigRel(before)
	if err := app.replaceMosDNSRuleSource(before); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"new"}`))
	req.SetPathValue("id", before.ID)
	w := httptest.NewRecorder()
	app.handleMosDNSRuleSourcePut(w, req)
	got, ok := app.findMosDNSRuleSource(before.ID)
	if w.Code != http.StatusConflict || !rejected.Load() || !active.Load() || !ok || got.Name != "old" {
		t.Fatalf("status %d, previous active %t, saved rule %q", w.Code, active.Load(), got.Name)
	}
}

func TestManagedPIDWriteFailureReapsChild(t *testing.T) {
	app := newTestApp(t)
	installTestMihomoBinary(t, app, "exec sleep 2\n")
	sm := app.Services
	spec, err := sm.spec("mihomo")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(spec.PIDFile, 0700); err != nil {
		t.Fatal(err)
	}
	_, err = sm.Start(t.Context(), "mihomo")
	sm.mu.Lock()
	cmd := sm.procs["mihomo"]
	sm.mu.Unlock()
	if cmd != nil {
		_ = cmd.Process.Kill()
	}
	if err == nil || cmd != nil || !strings.Contains(err.Error(), "PID") {
		t.Fatalf("unmanaged child after PID write failure: %v", err)
	}
}

func TestCanceledRestartReturnsFailure(t *testing.T) {
	app := newTestApp(t)
	app.Services.startupProbe = nil // Fixture does not bind the managed config ports.
	installTestMihomoBinary(t, app, "exec sleep 10\n")
	sm := app.Services
	defer sm.Shutdown(context.Background())
	st, err := sm.Start(t.Context(), "mihomo")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	after, err := sm.Restart(ctx, "mihomo")
	if err == nil || after.PID != st.PID || !after.Running {
		t.Fatalf("canceled restart: %v, pid %d -> %d", err, st.PID, after.PID)
	}
}

func TestShortCrashesIncreaseDelay(t *testing.T) {
	app := newTestApp(t)
	app.Services.startupProbe = nil // Fixture does not bind the managed config ports.
	log := filepath.Join(app.DataDir, "starts")
	installTestMihomoBinary(t, app, "echo started >> '"+log+"'\nexec sleep 0.65\n")
	defer app.Services.Shutdown(context.Background())
	if _, err := app.Services.Start(t.Context(), "mihomo"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(9 * time.Second)
	var second time.Time
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(log)
		switch len(strings.Fields(string(b))) {
		case 2:
			if second.IsZero() {
				second = time.Now()
			}
		case 3:
			if second.IsZero() || time.Since(second) < 2300*time.Millisecond {
				t.Fatal("rapid exits did not increase restart delay")
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("automatic restart did not launch three children")
}

func TestFailedManualRestartPreservesPendingRetry(t *testing.T) {
	a := newTestApp(t)
	a.Services.startupProbe = nil // Fixture does not bind the managed config ports.
	installTestMihomoBinary(t, a, "exec sleep 0.65\n")
	sm := a.Services
	defer sm.Shutdown(context.Background())
	if _, err := sm.Start(t.Context(), "mihomo"); err != nil {
		t.Fatal(err)
	}
	pending := func() bool { sm.mu.Lock(); defer sm.mu.Unlock(); return sm.restartTimers["mihomo"] != nil }
	end := time.Now().Add(3 * time.Second)
	for !pending() && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	if !pending() {
		t.Fatal("fixture did not reach retry")
	}
	spec, err := sm.spec("mihomo")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(spec.Binary, spec.Binary+".unavailable"); err != nil {
		t.Fatal(err)
	}
	if _, err := sm.Restart(t.Context(), "mihomo"); err == nil || !strings.Contains(err.Error(), "binary not installed") {
		t.Fatalf("unexpected restart result: %v", err)
	}
	installTestMihomoBinary(t, a, "exec sleep 10\n")
	end = time.Now().Add(5 * time.Second)
	for !sm.Status("mihomo").Running && time.Now().Before(end) {
		time.Sleep(20 * time.Millisecond)
	}
	desired := a.setting(serviceDesiredKey("mihomo"), "")
	if desired != "true" {
		t.Fatalf("unexpected desired value %s", desired)
	}
	if !sm.Status("mihomo").Running {
		t.Errorf("desired=%s, running=false, pending retry=%v after binary restored", desired, pending())
	}
}

func TestMosDNSRuleToggleRollback(t *testing.T) {
	for _, rejectPUT := range []bool{true, false} {
		name := "cache flush failed"
		if rejectPUT {
			name = "update rejected"
		}
		t.Run(name, func(t *testing.T) {
			a := newTestApp(t)
			var published, flushed atomic.Bool
			controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut && r.URL.Path == "/plugins/cuscn/config/old" {
					published.Store(true)
					if rejectPUT {
						http.Error(w, "fixture", http.StatusServiceUnavailable)
						return
					}
				}
				if r.URL.Path == "/plugins/cache_all/flush" {
					flushed.Store(true)
					http.Error(w, "fixture", http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write([]byte("{}"))
			}))
			defer controller.Close()
			a.setSetting("mosdns_api_endpoint", controller.URL)
			markMosDNSRunningForTest(t, a)
			before := mosDNSRuleSource{ID: "review", Name: "old", SourceType: "srs", Type: "cuscn", Enabled: true, Files: "srs/old.srs"}
			before.ConfigPath = mosDNSRuleSourceConfigRel(before)
			if err := a.replaceMosDNSRuleSource(before); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"enabled":false}`))
			req.SetPathValue("id", before.ID)
			w := httptest.NewRecorder()
			a.handleMosDNSRuleSourcePut(w, req)
			got, ok := a.findMosDNSRuleSource(before.ID)
			if w.Code != http.StatusConflict || !published.Load() || flushed.Load() == rejectPUT {
				t.Fatalf("fixture not reached, status=%d", w.Code)
			}
			if !ok || got.Enabled != rejectPUT {
				t.Errorf("PUT rejected=%t, saved record exists=%t enabled=%t", rejectPUT, ok, got.Enabled)
			}
		})
	}
}
