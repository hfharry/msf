package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	proxyGroupSelectionsSettingKey = "proxy.group_selections"
	proxyRuntimeModeSettingKey     = "proxy.runtime_mode"
)

// SwitchProxyCoreRequest specifies a dual-core hot-switch operation.
type SwitchProxyCoreRequest struct {
	Target      string `json:"target"`
	AutoInstall *bool  `json:"auto_install,omitempty"`
	DryRun      bool   `json:"dry_run,omitempty"`
	OfflineOnly bool   `json:"offline_only,omitempty"`
}

// SwitchProxyCoreResult describes the outcome of a dual-core hot-switch.
type SwitchProxyCoreResult struct {
	PreviousCore   string                `json:"previous_core"`
	ActiveCore     string                `json:"active_core"`
	Switched       bool                  `json:"switched"`
	RuntimeDesired string                `json:"runtime_desired"`
	ReplayedMode   string                `json:"replayed_mode,omitempty"`
	ReplayedGroups map[string]string     `json:"replayed_groups,omitempty"`
	FlushedMosDNS  bool                  `json:"flushed_mosdns"`
	AutoInstalled  bool                  `json:"auto_installed"`
	CompileReport  *SingBoxCompileReport `json:"compile_report,omitempty"`
	DurationMs     int64                 `json:"duration_ms"`
}

// SwitchProxyCore performs the 4-stage zero-leak atomic hot-switch between
// Mihomo and Sing-Box (reF1nd):
//  1. Zero-downtime offline preflight (`sing-box check` / `mihomo -t`)
//  2. Snapshot `:9090` mode & Selector group selections into SQLite
//  3. Keep `table inet msf` & `table 100` loaded during cutover; auto-rollback on error
//  4. Replay mode/selections onto new core, flush MosDNS FakeIP caches, reset telemetry baseline
func (a *App) SwitchProxyCore(ctx context.Context, req SwitchProxyCoreRequest) (*SwitchProxyCoreResult, error) {
	started := time.Now()
	target := strings.ToLower(strings.TrimSpace(req.Target))
	switch target {
	case "mihomo":
	case "singbox", "sing-box":
		target = "singbox"
	default:
		return nil, fmt.Errorf("unsupported target proxy core %q (expected mihomo or singbox)", req.Target)
	}

	autoInstall := req.AutoInstall == nil || *req.AutoInstall
	autoInstalled := false
	if !a.Services.Status(target).Installed {
		if !autoInstall {
			return nil, fmt.Errorf("%s binary is not installed", target)
		}
		// Download and verify binary digest outside networkRuntimeMu so status
		// queries stay responsive during network I/O.
		if err := a.installComponent(target, nil); err != nil {
			return nil, fmt.Errorf("auto-install %s failed: %w", target, err)
		}
		autoInstalled = true
	}

	// Strict lock order: networkRuntimeMu -> configApplyMu.
	a.networkRuntimeMu.Lock()
	defer a.networkRuntimeMu.Unlock()

	previous := a.activeProxyCoreOrDefault()
	desired := a.networkRuntimeDesired()
	res := &SwitchProxyCoreResult{
		PreviousCore:   previous,
		ActiveCore:     previous,
		RuntimeDesired: desired,
		AutoInstalled:  autoInstalled,
	}

	// Stage 1: Zero-downtime preflight (old core keeps forwarding untouched).
	a.configApplyMu.Lock()
	var compileReport *SingBoxCompileReport
	var prepErr error
	if target == "singbox" {
		prepErr = a.prepareSingBoxRuntimeConfig()
		if prepErr == nil && a.singboxConfigMode() != "custom" {
			compileReport = a.loadSingBoxCompileReport()
		}
	} else {
		prepErr = a.prepareMihomoRuntimeConfig()
	}
	if prepErr != nil {
		a.configApplyMu.Unlock()
		return nil, fmt.Errorf("prepare %s config: %w", target, prepErr)
	}
	if target == "singbox" {
		if err := a.validateSingBoxRuntimeConfig(ctx); err != nil {
			a.configApplyMu.Unlock()
			return nil, fmt.Errorf("%s preflight check failed: %w", target, err)
		}
	} else {
		if err := a.validateMihomoRuntimeBinary(ctx); err != nil {
			a.configApplyMu.Unlock()
			return nil, fmt.Errorf("%s preflight check failed: %w", target, err)
		}
	}
	a.configApplyMu.Unlock()
	res.CompileReport = compileReport

	if req.DryRun {
		res.ActiveCore = target
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}

	// Stage 2: Snapshot current runtime mode & Selector group selections.
	snapMode, snapGroups := a.captureProxySelectionSnapshot(previous)

	// Respect stopped-runtime invariant and offline-only CLI mode: never start
	// processes or touch nftables if desired state is stopped (and no core is
	// running) or if the caller explicitly requested OfflineOnly.
	oldStatus := a.Services.Status(previous)
	oldRunning := oldStatus.Running || oldStatus.Status == "starting" || oldStatus.PID > 0
	if req.OfflineOnly {
		if oldRunning {
			return nil, fmt.Errorf("offline switch-core refused: %s is running (pid=%d); delegate via control socket or stop services first", previous, oldStatus.PID)
		}
		if err := a.commitProxyCoreSwitchState(previous, target, false); err != nil {
			return nil, err
		}
		res.ActiveCore = target
		res.Switched = previous != target
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}
	if desired == runtimeStateStopped && !oldRunning {
		if err := a.commitProxyCoreSwitchState(previous, target, false); err != nil {
			return nil, err
		}
		res.ActiveCore = target
		res.Switched = previous != target
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}

	// Stage 3: Zero-leak atomic cutover.
	// Note: table inet msf and table 100 intentionally stay loaded in nftables
	// mode so no packet leaks directly out WAN during the core swap.
	if previous != target && oldRunning {
		if _, err := a.Services.Stop(ctx, previous); err != nil {
			return nil, fmt.Errorf("stop previous core %s: %w", previous, err)
		}
	}

	var startErr error
	var startedStatus ServiceStatus
	if previous != target {
		startedStatus, startErr = a.Services.Start(ctx, target)
	} else if !oldRunning {
		startedStatus, startErr = a.Services.Start(ctx, target)
	} else {
		startedStatus, startErr = a.Services.Restart(ctx, target)
	}
	var probeErr error
	if startErr == nil && startedStatus.Running {
		probeErr = a.probeMihomoConfigController(ctx)
	} else if startErr == nil {
		probeErr = fmt.Errorf("%s is not running after start", target)
	}

	if startErr != nil || probeErr != nil {
		cause := startErr
		if cause == nil {
			cause = probeErr
		}
		if previous != target {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_, _ = a.Services.Stop(rbCtx, target)
			a.Services.setDesired(target, false)
			var rbErr error
			if oldRunning {
				_, rbErr = a.Services.Start(rbCtx, previous)
				a.Services.setDesired(previous, true)
				if rbErr == nil {
					_ = a.probeMihomoConfigController(rbCtx)
					_, _ = a.replayProxySelectionSnapshot(snapMode, snapGroups)
				}
			}
			if rbErr != nil {
				return nil, fmt.Errorf("switch to %s failed (%v); rollback to %s failed: %w", target, cause, previous, rbErr)
			}
			return nil, fmt.Errorf("switch to %s failed (%v); automatically rolled back to %s", target, cause, previous)
		}
		return nil, fmt.Errorf("restart %s failed: %w", target, cause)
	}

	// Stage 4: Replay mode & Selector selections, flush MosDNS FakeIP caches, reset telemetry.
	replayedMode, replayedGroups := a.replayProxySelectionSnapshot(snapMode, snapGroups)
	res.ReplayedMode = replayedMode
	res.ReplayedGroups = replayedGroups

	if a.flushMosDNSFakeIPCaches() == nil {
		res.FlushedMosDNS = true
	}

	if err := a.commitProxyCoreSwitchState(previous, target, true); err != nil {
		if previous != target {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_, _ = a.Services.Stop(rbCtx, target)
			a.Services.setDesired(target, false)
			var rbErr error
			if oldRunning {
				_, rbErr = a.Services.Start(rbCtx, previous)
				if rbErr == nil {
					a.Services.setDesired(previous, true)
					_ = a.probeMihomoConfigController(rbCtx)
					_, _ = a.replayProxySelectionSnapshot(snapMode, snapGroups)
					_ = a.flushMosDNSFakeIPCaches()
					a.resetProxyTrafficTelemetryBaseline()
				}
			}
			if rbErr != nil {
				return nil, fmt.Errorf("persist proxy_core=%s failed (%v); rollback to %s failed (recovery needed): %w", target, err, previous, rbErr)
			}
			return nil, fmt.Errorf("persist proxy_core=%s failed (%v); automatically rolled back to %s", target, err, previous)
		}
		return nil, fmt.Errorf("persist proxy_core=%s failed: %w", target, err)
	}
	a.resetProxyTrafficTelemetryBaseline()

	res.ActiveCore = target
	res.Switched = previous != target
	res.DurationMs = time.Since(started).Milliseconds()
	return res, nil
}

func (a *App) validateSingBoxRuntimeConfig(ctx context.Context) error {
	spec, err := a.Services.spec("singbox")
	if err != nil {
		return err
	}
	if _, err := os.Stat(spec.Binary); err != nil {
		return fmt.Errorf("sing-box binary not installed at %s", spec.Binary)
	}
	cfgPath := singboxRuntimeConfigPath(a.DataDir)
	out, err := combinedOutputWithTimeout(ctx, 10*time.Second, spec.Binary, "check", "-D", spec.Dir, "-c", cfgPath)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	if a.singboxConfigMode() == "custom" {
		if rel := strings.TrimSpace(a.setting(singboxAppliedUserConfigKey, "")); rel != "" {
			if raw, readErr := a.readTextFile(rel); readErr == nil && strings.TrimSpace(raw) != "" {
				a.saveLastGoodSingBoxCustom(rel, raw)
			}
		}
	}
	return nil
}

func (a *App) validateMihomoRuntimeBinary(ctx context.Context) error {
	spec, err := a.Services.spec("mihomo")
	if err != nil {
		return err
	}
	if _, err := os.Stat(spec.Binary); err != nil {
		return fmt.Errorf("mihomo binary not installed at %s", spec.Binary)
	}
	cfgPath := mihomoRuntimeConfigPath(a.DataDir)
	out, err := combinedOutputWithTimeout(ctx, 10*time.Second, spec.Binary, "-d", spec.Dir, "-t", "-f", cfgPath)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func (a *App) commitProxyCoreSwitchState(previous, target string, targetDesired bool) error {
	target = normalizeProxyCore(target)
	if target != "mihomo" && target != "singbox" {
		return fmt.Errorf("invalid proxy core %q", target)
	}
	previous = normalizeProxyCore(previous)

	a.settingsWriteMu.Lock()
	defer a.settingsWriteMu.Unlock()

	tx, err := a.DB.Begin()
	if err != nil {
		return fmt.Errorf("begin proxy core commit transaction: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.Exec(`update system_setups set proxy_core=?,updated_at=? where id=(select id from system_setups order by id desc limit 1)`, target, nowString())
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("verify proxy_core update rows: %w", err)
	}
	if rows != 1 {
		return fmt.Errorf("persist proxy_core=%s updated %d system_setups rows (expected 1); setup record missing", target, rows)
	}

	nowTS := time.Now()
	if previous != "" && previous != target {
		if _, err := tx.Exec(`insert or replace into settings(key,value,updated_at) values(?,?,?)`, serviceDesiredKey(previous), "false", nowTS); err != nil {
			return fmt.Errorf("clear previous desired flag: %w", err)
		}
	}
	desiredVal := "false"
	if targetDesired {
		desiredVal = "true"
	}
	if _, err := tx.Exec(`insert or replace into settings(key,value,updated_at) values(?,?,?)`, serviceDesiredKey(target), desiredVal, nowTS); err != nil {
		return fmt.Errorf("update target desired flag: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit proxy core state: %w", err)
	}
	tx = nil
	return nil
}

func (a *App) updateLatestSetupProxyCore(core string) error {
	core = normalizeProxyCore(core)
	if core != "mihomo" && core != "singbox" {
		return fmt.Errorf("invalid proxy core %q", core)
	}
	res, err := a.DB.Exec(`update system_setups set proxy_core=?,updated_at=? where id=(select id from system_setups order by id desc limit 1)`, core, nowString())
	if err != nil {
		return err
	}
	if rows, rErr := res.RowsAffected(); rErr == nil && rows != 1 {
		return fmt.Errorf("update proxy_core=%s affected %d rows (expected 1)", core, rows)
	}
	return nil
}

func (a *App) loadPersistedProxySelections() map[string]string {
	raw := strings.TrimSpace(a.setting(proxyGroupSelectionsSettingKey, ""))
	if raw == "" {
		return map[string]string{}
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return map[string]string{}
	}
	return out
}

func (a *App) savePersistedProxySelection(group, selected string) {
	group = strings.TrimSpace(group)
	selected = strings.TrimSpace(selected)
	if group == "" || selected == "" {
		return
	}
	m := a.loadPersistedProxySelections()
	m[group] = selected
	if b, err := json.Marshal(m); err == nil {
		a.setSetting(proxyGroupSelectionsSettingKey, string(b))
	}
}

func (a *App) captureProxySelectionSnapshot(core string) (string, map[string]string) {
	mode := strings.ToLower(strings.TrimSpace(a.setting(proxyRuntimeModeSettingKey, "")))
	if a.networkRuntimeDesired() == runtimeStateDirect {
		mode = "direct"
	}
	selections := a.loadPersistedProxySelections()
	if a.Services.Status(core).Running {
		if cfgDoc, ok, err := a.mihomoControllerJSONWithTimeout(http.MethodGet, "/configs", nil, 2*time.Second); err == nil && ok {
			if m := toMap(cfgDoc); m != nil {
				if liveMode := strings.ToLower(strings.TrimSpace(sbStr(m["mode"]))); liveMode == "rule" || liveMode == "direct" || liveMode == "global" {
					mode = liveMode
				}
			}
		}
		if pDoc, ok, err := a.mihomoControllerJSONWithTimeout(http.MethodGet, "/proxies", nil, 2*time.Second); err == nil && ok {
			if root := toMap(pDoc); root != nil {
				proxies := toMap(root["proxies"])
				for name, raw := range proxies {
					info := toMap(raw)
					if info == nil {
						continue
					}
					typ := strings.ToLower(strings.TrimSpace(sbStr(info["type"])))
					if typ != "selector" && typ != "select" {
						continue
					}
					if now := strings.TrimSpace(sbStr(info["now"])); now != "" {
						selections[name] = now
					}
				}
			}
		}
	}
	if mode == "" {
		mode = "rule"
	}
	a.setSetting(proxyRuntimeModeSettingKey, mode)
	if b, err := json.Marshal(selections); err == nil {
		a.setSetting(proxyGroupSelectionsSettingKey, string(b))
	}
	return mode, selections
}

func (a *App) replayProxySelectionSnapshot(mode string, selections map[string]string) (string, map[string]string) {
	replayedMode := ""
	targetMode := strings.ToLower(strings.TrimSpace(mode))
	if a.networkRuntimeDesired() == runtimeStateDirect {
		targetMode = "direct"
	}
	if targetMode == "rule" || targetMode == "direct" || targetMode == "global" {
		body, _ := json.Marshal(map[string]string{"mode": targetMode})
		if _, ok, err := a.mihomoControllerJSONWithTimeout(http.MethodPatch, "/configs", body, 2*time.Second); err == nil && ok {
			replayedMode = targetMode
		}
	}

	replayed := map[string]string{}
	if len(selections) == 0 {
		return replayedMode, replayed
	}
	pDoc, ok, err := a.mihomoControllerJSONWithTimeout(http.MethodGet, "/proxies", nil, 2*time.Second)
	if err != nil || !ok {
		return replayedMode, replayed
	}
	root := toMap(pDoc)
	proxies := toMap(root["proxies"])
	if len(proxies) == 0 {
		return replayedMode, replayed
	}

	// Two passes ensure nested selector groups replay cleanly.
	for pass := 0; pass < 2; pass++ {
		for group, want := range selections {
			if _, done := replayed[group]; done {
				continue
			}
			info := toMap(proxies[group])
			if info == nil {
				continue
			}
			all := toStringList(info["all"])
			allowed := false
			for _, candidate := range all {
				if candidate == want {
					allowed = true
					break
				}
			}
			if !allowed {
				continue
			}
			body, _ := json.Marshal(map[string]string{"name": want})
			if _, ok, err := a.mihomoControllerJSONWithTimeout(http.MethodPut, "/proxies/"+url.PathEscape(group), body, 2*time.Second); err == nil && ok {
				replayed[group] = want
			}
		}
	}
	return replayedMode, replayed
}

func (a *App) flushMosDNSFakeIPCaches() error {
	var firstErr error
	for _, tag := range []string{"my_fakeiplist", "cache_all", "cache_all_noleak"} {
		err := a.mosDNSRuntimeJSONRequest(http.MethodPost, "/plugins/"+tag+"/flush", nil, nil)
		if err != nil {
			err = a.mosDNSRuntimeJSONRequest(http.MethodGet, "/plugins/"+tag+"/flush", nil, nil)
		}
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("flush %s: %w", tag, err)
		}
	}
	return firstErr
}

// ActiveProxyCoreName returns the normalized active proxy core ("mihomo" or "singbox").
func (a *App) ActiveProxyCoreName() string {
	return a.activeProxyCoreOrDefault()
}

// singboxRuntimeConfigPathHelper ensures caller files stay clean when referencing config paths.
func (a *App) activeProxyCoreConfigPath() string {
	if a.activeProxyCore() == "singbox" {
		return singboxRuntimeConfigPath(a.DataDir)
	}
	return filepath.Join(a.DataDir, mihomoActiveConfigRelPath)
}
