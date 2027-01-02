package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestDualCoreProxyAPIAndRBAC(t *testing.T) {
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
	if err := a.writeGeneratedConfigs(cfg); err != nil {
		t.Fatal(err)
	}
	adminToken := loginTestRole(t, a, "admin-u", "admin")
	opToken := loginTestRole(t, a, "op-u", "operator")
	viewerToken := loginTestRole(t, a, "view-u", "viewer")

	// GET /api/v1/proxy/core works for admin/operator/viewer.
	for name, tok := range map[string]string{"admin": adminToken, "operator": opToken, "viewer": viewerToken} {
		rec := requestJSON(t, a, http.MethodGet, "/api/v1/proxy/core", tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET /api/v1/proxy/core status=%d body=%s", name, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"active_core":"mihomo"`) {
			t.Fatalf("%s missing active_core: %s", name, rec.Body.String())
		}
	}

	// POST /api/v1/proxy/core/switch is admin-only.
	for name, tok := range map[string]string{"operator": opToken, "viewer": viewerToken} {
		rec := requestJSON(t, a, http.MethodPost, "/api/v1/proxy/core/switch", tok, map[string]any{"target": "singbox"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s POST /api/v1/proxy/core/switch expected 403, got %d body=%s", name, rec.Code, rec.Body.String())
		}
	}

	// Viewer cannot read sensitive Sing-Box config files.
	for _, path := range []string{"/api/v1/singbox/config", "/api/v1/singbox/user-configs", "/api/v1/singbox/config/mode"} {
		rec := requestJSON(t, a, http.MethodGet, path, viewerToken, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer GET %s expected 403, got %d body=%s", path, rec.Code, rec.Body.String())
		}
	}

	// Admin can preview compiled Sing-Box config without switching cores.
	preview := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/compile-preview", adminToken, map[string]any{})
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), `clash_api`) || !strings.Contains(preview.Body.String(), `"compiled_groups":31`) {
		t.Fatalf("compile-preview unexpected status=%d body=%s", preview.Code, preview.Body.String())
	}
	if a.activeProxyCore() != "mihomo" {
		t.Fatalf("compile-preview must not switch active core, got %q", a.activeProxyCore())
	}

	// Admin switch when a required rule-set is missing and unreachable must be rejected at preflight (400) rather than writing an empty placeholder.
	a.persistNetworkRuntimeDesired(runtimeStateStopped)
	writeFakeCoreBinary(t, filepath.Join(a.DataDir, "data/binaries/singbox/sing-box"), `if [ "$1" = "check" ]; then exit 0; fi; exit 0`)
	missingYAML := "rule-providers:\n  corp:\n    type: http\n    behavior: domain\n    path: ./absent.yaml\n    url: http://127.0.0.1:1/absent.yaml\nrules:\n  - RULE-SET,corp,REJECT\n  - MATCH,DIRECT\n"
	if err := a.writeTextFileDirect(mihomoActiveConfigRelPath, missingYAML); err != nil {
		t.Fatal(err)
	}
	swBlocked := requestJSON(t, a, http.MethodPost, "/api/v1/proxy/core/switch", adminToken, map[string]any{"target": "singbox", "auto_install": false})
	if swBlocked.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when required rule-set is missing/unreachable, got status=%d body=%s", swBlocked.Code, swBlocked.Body.String())
	}

	// Admin can switch core cleanly while runtime is stopped when Mihomo config is self-contained.
	if err := a.writeTextFileDirect(mihomoActiveConfigRelPath, "rules:\n  - MATCH,DIRECT\n"); err != nil {
		t.Fatal(err)
	}
	sw := requestJSON(t, a, http.MethodPost, "/api/v1/proxy/core/switch", adminToken, map[string]any{"target": "singbox", "auto_install": false})
	if sw.Code != http.StatusOK || !strings.Contains(sw.Body.String(), `"active_core":"singbox"`) {
		t.Fatalf("admin switch failed status=%d body=%s", sw.Code, sw.Body.String())
	}

	// Unified overview endpoint reflects active Sing-Box core.
	ov := requestJSON(t, a, http.MethodGet, "/api/v1/mihomo/overview", adminToken, nil)
	if ov.Code != http.StatusOK || !strings.Contains(ov.Body.String(), `"active_core":"singbox"`) {
		t.Fatalf("overview did not reflect active singbox core: %d %s", ov.Code, ov.Body.String())
	}

	// Save & apply a custom Sing-Box user config, then restore generated mode.
	customJSON := `{"log":{"level":"info"},"inbounds":[],"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"final":"DIRECT"}}`
	save := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/user-configs", adminToken, map[string]any{
		"name":      "lab.json",
		"content":   customJSON,
		"overwrite": true,
	})
	if save.Code != http.StatusOK || !strings.Contains(save.Body.String(), `"success":true`) {
		t.Fatalf("save singbox user config failed: %d %s", save.Code, save.Body.String())
	}
	applyRec := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/user-configs/apply", adminToken, map[string]any{
		"path":    "configs/singbox/user_configs/lab.json",
		"restart": false,
	})
	if applyRec.Code != http.StatusOK || a.singboxConfigMode() != "custom" {
		t.Fatalf("apply singbox user config failed: %d mode=%s body=%s", applyRec.Code, a.singboxConfigMode(), applyRec.Body.String())
	}
	restore := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/config/restore-default?restart=false", adminToken, nil)
	if restore.Code != http.StatusOK || a.singboxConfigMode() != "generated" {
		t.Fatalf("restore singbox default failed: %d mode=%s body=%s", restore.Code, a.singboxConfigMode(), restore.Body.String())
	}

	// Real validate endpoint invokes `sing-box check`.
	val := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/validate", adminToken, map[string]any{})
	if val.Code != http.StatusOK || !strings.Contains(val.Body.String(), `"valid":true`) {
		t.Fatalf("validate failed: %d %s", val.Code, val.Body.String())
	}
}

func TestDoctorAndBackupRestoreDualCore(t *testing.T) {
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
	// Use a self-contained custom Mihomo config so this offline unit test never depends on external HTTP rule-provider downloads.
	if err := a.writeTextFileDirect("configs/mihomo/user_configs/offline.yaml", "mode: rule\nrules:\n  - MATCH,DIRECT\n"); err != nil {
		t.Fatal(err)
	}
	a.setMihomoConfigMode("custom")
	a.setSetting(mihomoAppliedUserConfigKey, "configs/mihomo/user_configs/offline.yaml")
	if err := a.writeGeneratedConfigs(cfg); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"configs/mosdns", "configs/mihomo", "configs/singbox", "configs/network", "logs", "database", "data/binaries"} {
		if err := os.MkdirAll(filepath.Join(a.DataDir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	a.persistNetworkRuntimeDesired(runtimeStateStopped)
	a.SetConfiguredRuntimeDesired(cfg)
	writeFakeCoreBinary(t, filepath.Join(a.DataDir, "data/binaries/singbox/sing-box"), `exit 0`)

	report := a.RunDoctorReport(context.Background(), "msf")
	if report.ProxyCore != "singbox" {
		t.Fatalf("DoctorReport.ProxyCore = %q, want singbox", report.ProxyCore)
	}
	foundSingboxDir := false
	foundStandbyWarn := false
	for _, chk := range report.Checks {
		if chk.ID == "dir.configs_singbox" && chk.Status == "ok" {
			foundSingboxDir = true
		}
		if chk.ID == "service.mihomo_standby" && (chk.Status == "ok" || chk.Status == "warn") {
			foundStandbyWarn = true
		}
	}
	if !foundSingboxDir {
		t.Fatalf("doctor missing dir.configs_singbox ok check: %+v", report.Checks)
	}
	if !foundStandbyWarn {
		t.Fatalf("doctor missing standby mihomo check: %+v", report.Checks)
	}

	// Cross-core VACUUM INTO backup & restore: archive while singbox active, flip to mihomo, restore back to singbox.
	markerPath := filepath.Join(a.DataDir, "configs/singbox/user_configs/keep.json")
	if err := os.MkdirAll(filepath.Dir(markerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(`{"marker":"ok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	backupZip := filepath.Join(t.TempDir(), "backup.zip")
	if _, err := a.createFullBackupArchive(context.Background(), backupZip); err != nil {
		t.Fatalf("createFullBackupArchive: %v", err)
	}
	if err := a.updateLatestSetupProxyCore("mihomo"); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(markerPath)

	if err := a.restoreConfigArchive(context.Background(), backupZip, "configs"); err != nil {
		t.Fatalf("restoreConfigArchive: %v", err)
	}
	if got := a.activeProxyCore(); got != "singbox" {
		t.Fatalf("activeProxyCore after restore = %q, want singbox", got)
	}
	if got, err := os.ReadFile(markerPath); err != nil || string(got) != `{"marker":"ok"}` {
		t.Fatalf("singbox user config not restored: err=%v got=%q", err, got)
	}
}

func loginTestRole(t *testing.T, a *App, username, role string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(normalizePasswordForStorage("pw-123456")), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.DB.Exec(`insert into users(username,password,role,is_active,auth_version,created_at,updated_at) values(?,?,?,?,1,?,?)`, username, string(hash), role, true, nowString(), nowString())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	u, err := a.userByID(id)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := a.makeToken(u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestSingBoxCustomConfigSameNameOverwriteAndAtomicSaveApply(t *testing.T) {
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

	// Fake sing-box: `check -D <dir> -c <cfg>` fails if cfg contains "nonexistent-test-protocol" or "invalid-runtime".
	sbBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	writeFakeCoreBinary(t, sbBin, `
if [ "$1" = "check" ]; then
  cfg=""
  while [ $# -gt 0 ]; do
    if [ "$1" = "-c" ]; then cfg="$2"; shift 2; continue; fi
    shift
  done
  if grep -q "nonexistent-test-protocol" "$cfg" 2>/dev/null; then
    echo "unknown outbound type: nonexistent-test-protocol" >&2
    exit 1
  fi
  exit 0
fi
trap 'exit 0' TERM
while true; do sleep 1; done
`)
	a.Services.startupProbe = func(_, _ string) *startupProbe { return nil }

	// Seed valid custom config exactly like TestAudit080Switch/custom.
	rel := singboxUserConfigsRelDir + "/custom.json"
	goodJSON := `{"log":{"level":"info"},"inbounds":[],"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"final":"DIRECT"}}`
	if err := a.writeTextFileDirect(rel, goodJSON); err != nil {
		t.Fatal(err)
	}
	a.setSingBoxConfigMode("custom")
	a.setSetting(singboxAppliedUserConfigKey, rel)
	if err := a.prepareSingBoxRuntimeConfig(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.validateSingBoxRuntimeConfig(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := a.Services.Start(ctx, "singbox")
	if err != nil {
		t.Fatalf("start singbox: %v", err)
	}
	t.Cleanup(func() { _, _ = a.Services.Stop(ctx, "singbox") })
	origPID := st.PID

	// 1. Overwrite rel directly on disk with broken config and call applySingBoxUserConfigAndRespond.
	badJSON := `{"outbounds":[{"type":"nonexistent-test-protocol","tag":"fixture"}]}`
	if err := a.writeTextFileDirect(rel, badJSON); err != nil {
		t.Fatal(err)
	}
	rec := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/user-configs/apply", loginTestRole(t, a, "admin-sb", "admin"), map[string]any{
		"path":    rel,
		"restart": true,
	})
	if rec.Code == http.StatusOK {
		t.Fatalf("expected apply of broken custom config to fail, got 200: %s", rec.Body.String())
	}
	if after := a.Services.Status("singbox"); !after.Running || after.PID != origPID {
		t.Fatalf("singbox was disrupted by failed custom apply: origPID=%d after=%+v", origPID, after)
	}
	if err := a.validateSingBoxRuntimeConfig(ctx); err != nil {
		t.Fatalf("runtime config corrupted after failed apply: %v", err)
	}
	// Crucial: rel on disk must also be restored so any future prepareSingBoxRuntimeConfig() (e.g. crash auto-restart) succeeds.
	if err := a.prepareSingBoxRuntimeConfig(); err != nil {
		t.Fatalf("prepareSingBoxRuntimeConfig after rollback failed: %v", err)
	}
	if err := a.validateSingBoxRuntimeConfig(ctx); err != nil {
		t.Fatalf("runtime config after re-prepare failed: %v", err)
	}

	// 2. Atomic save-and-apply with broken JSON rejects without overwriting good custom.json or disturbing singbox.
	adminToken := loginTestRole(t, a, "admin-sb2", "admin")
	badSaveApply := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/user-configs/save-and-apply", adminToken, map[string]any{
		"name":    "custom.json",
		"content": badJSON,
		"restart": true,
	})
	if badSaveApply.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from save-and-apply on broken config, got %d: %s", badSaveApply.Code, badSaveApply.Body.String())
	}
	if diskRaw, err := a.readTextFile(rel); err != nil || strings.Contains(diskRaw, "nonexistent-test-protocol") {
		t.Fatalf("save-and-apply corrupted custom.json on failure: err=%v raw=%s", err, diskRaw)
	}
	if after := a.Services.Status("singbox"); !after.Running || after.PID != origPID {
		t.Fatalf("singbox was disrupted by failed save-and-apply: origPID=%d after=%+v", origPID, after)
	}

	// 3. Atomic save-and-apply with valid JSON succeeds and restarts singbox.
	goodV2 := `{"log":{"level":"warn"},"inbounds":[],"outbounds":[{"type":"direct","tag":"DIRECT"}],"route":{"final":"DIRECT"}}`
	okSaveApply := requestJSON(t, a, http.MethodPost, "/api/v1/sing-box/user-configs/save-and-apply", adminToken, map[string]any{
		"name":    "custom.json",
		"content": goodV2,
		"restart": true,
	})
	if okSaveApply.Code != http.StatusOK {
		t.Fatalf("expected 200 from valid save-and-apply, got %d: %s", okSaveApply.Code, okSaveApply.Body.String())
	}
	if diskRaw, err := a.readTextFile(rel); err != nil || !strings.Contains(diskRaw, `"warn"`) {
		t.Fatalf("custom.json was not updated by valid save-and-apply: err=%v raw=%s", err, diskRaw)
	}

	// 4. History rollback of a broken snapshot must fail (non-200) and keep active file + runtime valid.
	res, err := a.DB.Exec(`insert into config_histories(service,file_path,content,comment,created_by,created_at,updated_at) values(?,?,?,?,?,?,?)`, "singbox", rel, badJSON, "broken entry", "tester", nowString(), nowString())
	if err != nil {
		t.Fatal(err)
	}
	badHistID, _ := res.LastInsertId()
	rbRec := requestJSON(t, a, http.MethodPost, "/api/v1/singbox/config/"+strconv.FormatInt(badHistID, 10)+"/rollback", adminToken, nil)
	if rbRec.Code == http.StatusOK {
		t.Fatalf("expected broken history rollback to fail, got 200: %s", rbRec.Body.String())
	}
	if diskRaw, err := a.readTextFile(rel); err != nil || !strings.Contains(diskRaw, `"warn"`) {
		t.Fatalf("broken history rollback corrupted custom.json: err=%v raw=%s", err, diskRaw)
	}
}
