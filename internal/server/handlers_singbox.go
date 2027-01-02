package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (a *App) registerSingBoxRoutes(mux *http.ServeMux) {
	// Unified dual-core endpoints.
	mux.HandleFunc("GET /api/v1/proxy/core", a.handleProxyCoreStatus)
	mux.HandleFunc("POST /api/v1/proxy/core/switch", a.handleProxyCoreSwitch)

	// Real Sing-Box (reF1nd) lifecycle, config, custom JSON, history & validation APIs.
	mux.HandleFunc("GET /api/v1/singbox/status", a.handleSingBoxStatus)
	mux.HandleFunc("POST /api/v1/singbox/start", a.handleSingBoxStart)
	mux.HandleFunc("POST /api/v1/singbox/stop", a.handleSingBoxStop)
	mux.HandleFunc("POST /api/v1/singbox/restart", a.handleSingBoxRestart)
	mux.HandleFunc("POST /api/v1/singbox/install", a.handleSingBoxInstall)
	mux.HandleFunc("GET /api/v1/singbox/versions", a.handleSingBoxVersions)
	mux.HandleFunc("POST /api/v1/singbox/version", a.handleSingBoxVersionSwitch)
	mux.HandleFunc("POST /api/v1/singbox/compile-preview", a.handleSingBoxCompilePreview)
	mux.HandleFunc("GET /api/v1/singbox/configs", a.handleSingBoxConfigs)
	mux.HandleFunc("GET /api/v1/singbox/config", a.handleSingBoxConfig)
	mux.HandleFunc("PUT /api/v1/singbox/config", a.handleSingBoxConfigSave)
	mux.HandleFunc("POST /api/v1/singbox/config", a.handleSingBoxConfigSwitch)
	mux.HandleFunc("GET /api/v1/singbox/config/mode", a.handleSingBoxConfigMode)
	mux.HandleFunc("POST /api/v1/singbox/config/restore-default", a.handleSingBoxConfigRestoreDefault)
	mux.HandleFunc("GET /api/v1/singbox/user-configs", a.handleSingBoxUserConfigs)
	mux.HandleFunc("POST /api/v1/singbox/user-configs", a.handleSingBoxUserConfigSave)
	mux.HandleFunc("POST /api/v1/singbox/user-configs/apply", a.handleSingBoxUserConfigApply)
	mux.HandleFunc("POST /api/v1/singbox/user-configs/save-and-apply", a.handleSingBoxUserConfigSaveAndApply)
	mux.HandleFunc("DELETE /api/v1/singbox/user-configs/{name}", a.handleSingBoxUserConfigDelete)
	mux.HandleFunc("PUT /api/v1/singbox/config/{path...}", a.handleSingBoxConfigPathSave)
	mux.HandleFunc("POST /api/v1/singbox/config/{id}/rollback", a.handleSingBoxConfigRollback)
	mux.HandleFunc("POST /api/v1/singbox/validate", a.handleSingBoxValidate)
	mux.HandleFunc("GET /api/v1/singbox/logs", a.handleSingBoxLogs)

	mux.HandleFunc("GET /api/v1/sing-box/status", a.handleSingBoxStatus)
	mux.HandleFunc("POST /api/v1/sing-box/start", a.handleSingBoxStart)
	mux.HandleFunc("POST /api/v1/sing-box/stop", a.handleSingBoxStop)
	mux.HandleFunc("POST /api/v1/sing-box/restart", a.handleSingBoxRestart)
	mux.HandleFunc("POST /api/v1/sing-box/install", a.handleSingBoxInstall)
	mux.HandleFunc("GET /api/v1/sing-box/versions", a.handleSingBoxVersions)
	mux.HandleFunc("POST /api/v1/sing-box/version", a.handleSingBoxVersionSwitch)
	mux.HandleFunc("POST /api/v1/sing-box/compile-preview", a.handleSingBoxCompilePreview)
	mux.HandleFunc("GET /api/v1/sing-box/configs", a.handleSingBoxConfigs)
	mux.HandleFunc("GET /api/v1/sing-box/config", a.handleSingBoxConfig)
	mux.HandleFunc("PUT /api/v1/sing-box/config", a.handleSingBoxConfigSave)
	mux.HandleFunc("POST /api/v1/sing-box/config", a.handleSingBoxConfigSwitch)
	mux.HandleFunc("GET /api/v1/sing-box/config/mode", a.handleSingBoxConfigMode)
	mux.HandleFunc("POST /api/v1/sing-box/config/restore-default", a.handleSingBoxConfigRestoreDefault)
	mux.HandleFunc("GET /api/v1/sing-box/user-configs", a.handleSingBoxUserConfigs)
	mux.HandleFunc("POST /api/v1/sing-box/user-configs", a.handleSingBoxUserConfigSave)
	mux.HandleFunc("POST /api/v1/sing-box/user-configs/apply", a.handleSingBoxUserConfigApply)
	mux.HandleFunc("POST /api/v1/sing-box/user-configs/save-and-apply", a.handleSingBoxUserConfigSaveAndApply)
	mux.HandleFunc("DELETE /api/v1/sing-box/user-configs/{name}", a.handleSingBoxUserConfigDelete)
	mux.HandleFunc("PUT /api/v1/sing-box/config/{path...}", a.handleSingBoxConfigPathSave)
	mux.HandleFunc("POST /api/v1/sing-box/config/{id}/rollback", a.handleSingBoxConfigRollback)
	mux.HandleFunc("POST /api/v1/sing-box/validate", a.handleSingBoxValidate)
	mux.HandleFunc("GET /api/v1/sing-box/logs", a.handleSingBoxLogs)
}

func (a *App) handleProxyCoreStatus(w http.ResponseWriter, r *http.Request) {
	active := a.activeProxyCoreOrDefault()
	mihomoSt := a.enhancedServiceStatus("mihomo")
	singboxSt := a.enhancedServiceStatus("singbox")
	singboxSt["config_mode"] = a.singboxConfigMode()
	mihomoSt["config_mode"] = a.mihomoConfigMode()
	report := a.loadSingBoxCompileReport()
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"active_core":     active,
			"runtime_desired": a.networkRuntimeDesired(),
			"cores": map[string]any{
				"mihomo":  mihomoSt,
				"singbox": singboxSt,
			},
			"compile_report": report,
		},
	})
}

func (a *App) handleProxyCoreSwitch(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	var req SwitchProxyCoreRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	res, err := a.SwitchProxyCore(r.Context(), req)
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "unsupported target") || strings.Contains(err.Error(), "preflight check failed") {
			status = http.StatusBadRequest
		}
		writeError(w, status, "switch_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": res})
}

func (a *App) handleSingBoxStatus(w http.ResponseWriter, r *http.Request) {
	st := a.enhancedServiceStatus("singbox")
	st["config_mode"] = a.singboxConfigMode()
	st["active_core"] = a.activeProxyCoreOrDefault() == "singbox"
	st["compile_report"] = a.loadSingBoxCompileReport()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": st})
}

func (a *App) handleSingBoxStart(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	st, err := a.Services.Start(r.Context(), "singbox")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "error": err.Error(), "data": a.enhancedServiceStatus("singbox"), "raw": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": a.enhancedServiceStatus("singbox"), "raw": st})
}

func (a *App) handleSingBoxStop(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	st, err := a.Services.Stop(r.Context(), "singbox")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "error": err.Error(), "data": a.enhancedServiceStatus("singbox"), "raw": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": a.enhancedServiceStatus("singbox"), "raw": st})
}

func (a *App) handleSingBoxRestart(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	st, err := a.Services.Restart(r.Context(), "singbox")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "error": err.Error(), "data": a.enhancedServiceStatus("singbox"), "raw": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": a.enhancedServiceStatus("singbox"), "raw": st})
}

func (a *App) handleSingBoxInstall(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	if err := a.installComponent("singbox", nil); err != nil {
		writeError(w, http.StatusBadGateway, "install_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": a.enhancedServiceStatus("singbox")})
}

func (a *App) handleSingBoxVersions(w http.ResponseWriter, r *http.Request) {
	current := a.singboxVersion()
	items := []map[string]any{}
	if current != "" {
		items = append(items, map[string]any{"version": current, "current": true, "stream": "reF1nd-stable"})
	}
	if rel, err := a.componentRemoteInfo("singbox"); err == nil && rel.TagName != "" {
		items = append(items, map[string]any{"version": rel.TagName, "latest": true, "current": rel.TagName == current, "stream": "reF1nd-stable"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items, "current": current})
}

func (a *App) handleSingBoxVersionSwitch(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	if err := a.installComponent("singbox", nil); err != nil {
		writeError(w, http.StatusBadGateway, "install_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": a.enhancedServiceStatus("singbox")})
}

func (a *App) handleSingBoxCompilePreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SourceMihomoYAML string `json:"source_mihomo_yaml"`
	}
	_ = decodeJSON(r, &req)
	cfg, ok := a.latestSetupConfig()
	if !ok {
		cfg = SetupConfig{SelectedInterface: "eth0", EnableIPv6: true, LinuxProxyMode: "nft", ProxyCore: "singbox", MosDNSEnabled: true}
	}
	cfg.defaults()
	res, err := a.CompileMihomoToSingBox(r.Context(), cfg, SingBoxCompileOptions{
		WriteFiles:             false,
		SourceMihomoYAML:       req.SourceMihomoYAML,
		AllowPreviewIncomplete: true,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "compile_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"content": string(res.JSON),
			"report":  res.Report,
		},
	})
}

func (a *App) handleSingBoxConfigs(w http.ResponseWriter, r *http.Request) {
	rows, err := a.DB.Query(`select id,file_path,coalesce(created_by,''),coalesce(comment,''),coalesce(created_at,'') from config_histories where file_path like 'configs/singbox/%' and deleted_at is null order by id desc limit 50`)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": []any{}})
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var fp, by, note, created string
		if rows.Scan(&id, &fp, &by, &note, &created) == nil {
			items = append(items, map[string]any{"id": id, "file_path": fp, "created_by": by, "changed_by": by, "change_note": note, "comment": note, "created_at": created})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": items})
}

func (a *App) handleSingBoxConfig(w http.ResponseWriter, r *http.Request) {
	path := singboxActiveConfigRelPath
	if a.singboxConfigMode() == "custom" {
		if applied := strings.TrimSpace(a.setting(singboxAppliedUserConfigKey, "")); applied != "" {
			path = applied
		}
	}
	content, err := a.readTextFile(path)
	if err != nil {
		content = ""
	}
	runtimeContent, _ := a.readTextFile("configs/singbox/config.runtime.json")
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"content": content,
		"data": map[string]any{
			"path":            path,
			"content":         content,
			"runtime_content": runtimeContent,
			"mode":            a.singboxConfigModePayload(),
			"compile_report":  a.loadSingBoxCompileReport(),
		},
	})
}

func (a *App) handleSingBoxConfigSave(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	var req struct {
		Content string `json:"content"`
		Restart bool   `json:"restart"`
		Path    string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	a.saveSingBoxConfigCommon(w, r, req.Path, req.Content, req.Restart)
}

func (a *App) handleSingBoxConfigPathSave(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read_failed", err.Error())
		return
	}
	a.saveSingBoxConfigCommon(w, r, r.PathValue("path"), string(body), false)
}

func (a *App) saveSingBoxConfigCommon(w http.ResponseWriter, r *http.Request, targetPath, content string, restart bool) {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rel := strings.TrimSpace(targetPath)
	if rel == "" {
		rel = singboxActiveConfigRelPath
		if a.singboxConfigMode() == "custom" {
			if applied := strings.TrimSpace(a.setting(singboxAppliedUserConfigKey, "")); applied != "" {
				rel = applied
			}
		}
	}
	if !strings.HasPrefix(rel, "configs/singbox/") {
		rel = filepath.ToSlash(filepath.Join("configs/singbox", rel))
	}
	if err := a.writeTextFileDirect(rel, content); err != nil {
		writeError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	a.recordConfigHistory(rel, content, currentUsername(r), "sing-box config save")
	if err := a.prepareSingBoxRuntimeConfig(); err != nil {
		writeError(w, http.StatusBadRequest, "prepare_failed", err.Error())
		return
	}
	if restart && a.Services.Status("singbox").Installed && a.activeProxyCore() == "singbox" {
		if _, err := a.Services.Restart(r.Context(), "singbox"); err != nil {
			writeError(w, http.StatusInternalServerError, "restart_failed", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"path": rel, "saved": true}})
}

func (a *App) handleSingBoxConfigSwitch(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	var req struct {
		Path    string `json:"path"`
		Config  string `json:"config"`
		Restart bool   `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	target := firstNonEmpty(req.Path, req.Config)
	if target == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "path is required")
		return
	}
	a.applySingBoxUserConfigAndRespond(w, r, target, req.Restart)
}

func (a *App) handleSingBoxConfigMode(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": a.singboxConfigModePayload()})
}

func (a *App) handleSingBoxConfigRestoreDefault(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	a.setSingBoxConfigMode("generated")
	a.setSetting(singboxAppliedUserConfigKey, "")
	if err := a.prepareSingBoxRuntimeConfig(); err != nil {
		writeError(w, http.StatusInternalServerError, "compile_failed", err.Error())
		return
	}
	restarted := false
	if !strings.EqualFold(r.URL.Query().Get("restart"), "false") && a.activeProxyCore() == "singbox" && a.Services.Status("singbox").Running {
		if _, err := a.Services.Restart(r.Context(), "singbox"); err != nil {
			writeError(w, http.StatusInternalServerError, "restart_failed", err.Error())
			return
		}
		restarted = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"mode":      a.singboxConfigModePayload(),
			"restarted": restarted,
		},
	})
}

func (a *App) handleSingBoxUserConfigs(w http.ResponseWriter, r *http.Request) {
	dir := filepath.Join(a.DataDir, singboxUserConfigsRelDir)
	entries, err := os.ReadDir(dir)
	items := []map[string]any{}
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			rel := filepath.ToSlash(filepath.Join(singboxUserConfigsRelDir, e.Name()))
			info, _ := e.Info()
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			items = append(items, map[string]any{
				"name":   e.Name(),
				"path":   rel,
				"size":   size,
				"active": a.setting(singboxAppliedUserConfigKey, "") == rel && a.singboxConfigMode() == "custom",
			})
		}
	}
	sort.Slice(items, func(i, j int) bool { return sbStr(items[i]["name"]) < sbStr(items[j]["name"]) })
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"items":       items,
			"active_path": a.setting(singboxAppliedUserConfigKey, ""),
			"mode":        a.singboxConfigModePayload(),
		},
	})
}

func (a *App) handleSingBoxUserConfigSave(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	var req struct {
		Name      string `json:"name"`
		Content   string `json:"content"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	name := filepath.Base(strings.TrimSpace(req.Name))
	if name == "" || name == "." || name == ".." {
		writeError(w, http.StatusBadRequest, "bad_request", "valid filename required")
		return
	}
	if !strings.HasSuffix(strings.ToLower(name), ".json") {
		name += ".json"
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(req.Content), &parsed); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rel := filepath.ToSlash(filepath.Join(singboxUserConfigsRelDir, name))
	full := filepath.Join(a.DataDir, rel)
	if !req.Overwrite {
		if _, err := os.Stat(full); err == nil {
			writeError(w, http.StatusConflict, "config_exists", "file already exists")
			return
		}
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, "mkdir_failed", err.Error())
		return
	}
	if err := a.writeTextFileDirect(rel, req.Content); err != nil {
		writeError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	a.recordConfigHistory(rel, req.Content, currentUsername(r), "sing-box user config save")
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"name": name, "path": rel}})
}

func (a *App) handleSingBoxUserConfigApply(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	var req struct {
		Path    string `json:"path"`
		Name    string `json:"name"`
		Restart bool   `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	target := strings.TrimSpace(req.Path)
	if target == "" && strings.TrimSpace(req.Name) != "" {
		target = filepath.ToSlash(filepath.Join(singboxUserConfigsRelDir, filepath.Base(strings.TrimSpace(req.Name))))
	}
	a.applySingBoxUserConfigAndRespond(w, r, target, req.Restart)
}

func (a *App) handleSingBoxUserConfigSaveAndApply(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
		Restart *bool  `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	name := filepath.Base(strings.TrimSpace(req.Name))
	if name == "" || name == "." || name == ".." {
		writeError(w, http.StatusBadRequest, "bad_request", "valid filename required")
		return
	}
	if !strings.HasSuffix(strings.ToLower(name), ".json") {
		name += ".json"
	}
	restart := req.Restart == nil || *req.Restart
	rel := filepath.ToSlash(filepath.Join(singboxUserConfigsRelDir, name))

	a.configApplyMu.Lock()
	defer a.configApplyMu.Unlock()

	normalized, err := a.buildNormalizedCustomSingBoxJSON(req.Content)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := a.validateSingBoxConfigBytes(r.Context(), normalized); err != nil {
		writeError(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	full := filepath.Join(a.DataDir, rel)
	prevFileBytes, prevFileErr := os.ReadFile(full)
	prevRuntimeBytes, prevRuntimeErr := os.ReadFile(singboxRuntimeConfigPath(a.DataDir))
	prevMode := a.singboxConfigMode()
	prevApplied := a.setting(singboxAppliedUserConfigKey, "")

	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, "mkdir_failed", err.Error())
		return
	}
	if err := a.writeTextFileDirect(rel, req.Content); err != nil {
		writeError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	if err := a.writeTextFileDirect("configs/singbox/config.runtime.json", string(normalized)); err != nil {
		if prevFileErr == nil {
			_ = a.writeTextFileDirect(rel, string(prevFileBytes))
		} else {
			_ = os.Remove(full)
		}
		writeError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	a.setSingBoxConfigMode("custom")
	a.setSetting(singboxAppliedUserConfigKey, rel)

	restarted := false
	if restart && a.activeProxyCore() == "singbox" && a.Services.Status("singbox").Running {
		if _, err := a.Services.Restart(r.Context(), "singbox"); err != nil {
			if prevFileErr == nil {
				_ = a.writeTextFileDirect(rel, string(prevFileBytes))
			} else {
				_ = os.Remove(full)
			}
			a.setSingBoxConfigMode(prevMode)
			a.setSetting(singboxAppliedUserConfigKey, prevApplied)
			if prevRuntimeErr == nil {
				_ = a.writeTextFileDirect("configs/singbox/config.runtime.json", string(prevRuntimeBytes))
			} else {
				_ = a.prepareSingBoxRuntimeConfig()
			}
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
			_, _ = a.Services.Restart(rbCtx, "singbox")
			cancel()
			writeError(w, http.StatusInternalServerError, "restart_failed", err.Error())
			return
		}
		restarted = true
	}

	a.saveLastGoodSingBoxCustom(rel, req.Content)
	a.recordConfigHistory(rel, req.Content, currentUsername(r), "sing-box user config save-and-apply")
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"name":      name,
			"path":      rel,
			"mode":      a.singboxConfigModePayload(),
			"restarted": restarted,
		},
	})
}

func (a *App) applySingBoxUserConfigAndRespond(w http.ResponseWriter, r *http.Request, rel string, restart bool) {
	rel = filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
	if !strings.HasPrefix(rel, singboxUserConfigsRelDir+"/") {
		writeError(w, http.StatusBadRequest, "bad_request", "path must be under "+singboxUserConfigsRelDir)
		return
	}
	if _, err := os.Stat(filepath.Join(a.DataDir, rel)); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "user config not found")
		return
	}

	a.configApplyMu.Lock()
	defer a.configApplyMu.Unlock()

	prevMode := a.singboxConfigMode()
	prevApplied := a.setting(singboxAppliedUserConfigKey, "")
	restoreSameNameOnFailure := func() {
		if prevMode == "custom" && prevApplied == rel {
			if lastGood, ok := a.loadLastGoodSingBoxCustom(rel); ok {
				_ = a.writeTextFileDirect(rel, lastGood)
			}
		}
	}

	raw, err := a.readTextFile(rel)
	if err != nil {
		restoreSameNameOnFailure()
		writeError(w, http.StatusBadRequest, "apply_failed", err.Error())
		return
	}
	normalized, err := a.buildNormalizedCustomSingBoxJSON(raw)
	if err != nil {
		restoreSameNameOnFailure()
		writeError(w, http.StatusBadRequest, "apply_failed", err.Error())
		return
	}
	if err := a.validateSingBoxConfigBytes(r.Context(), normalized); err != nil {
		restoreSameNameOnFailure()
		writeError(w, http.StatusBadRequest, "apply_failed", err.Error())
		return
	}

	prevRuntimeBytes, prevRuntimeErr := os.ReadFile(singboxRuntimeConfigPath(a.DataDir))
	if err := a.writeTextFileDirect("configs/singbox/config.runtime.json", string(normalized)); err != nil {
		writeError(w, http.StatusInternalServerError, "apply_failed", err.Error())
		return
	}
	a.setSingBoxConfigMode("custom")
	a.setSetting(singboxAppliedUserConfigKey, rel)

	restarted := false
	if restart && a.activeProxyCore() == "singbox" && a.Services.Status("singbox").Running {
		if _, err := a.Services.Restart(r.Context(), "singbox"); err != nil {
			restoreSameNameOnFailure()
			a.setSingBoxConfigMode(prevMode)
			a.setSetting(singboxAppliedUserConfigKey, prevApplied)
			if prevRuntimeErr == nil {
				_ = a.writeTextFileDirect("configs/singbox/config.runtime.json", string(prevRuntimeBytes))
			} else {
				_ = a.prepareSingBoxRuntimeConfig()
			}
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
			_, _ = a.Services.Restart(rbCtx, "singbox")
			cancel()
			writeError(w, http.StatusInternalServerError, "restart_failed", err.Error())
			return
		}
		restarted = true
	}
	a.saveLastGoodSingBoxCustom(rel, raw)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"mode":      a.singboxConfigModePayload(),
			"restarted": restarted,
		},
	})
}

func (a *App) handleSingBoxUserConfigDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	name := filepath.Base(strings.TrimSpace(r.PathValue("name")))
	rel := filepath.ToSlash(filepath.Join(singboxUserConfigsRelDir, name))
	if a.singboxConfigMode() == "custom" && a.setting(singboxAppliedUserConfigKey, "") == rel {
		writeError(w, http.StatusConflict, "in_use", "cannot delete active custom config")
		return
	}
	if err := os.Remove(filepath.Join(a.DataDir, rel)); err != nil && !os.IsNotExist(err) {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "deleted": rel})
}

func (a *App) handleSingBoxConfigRollback(w http.ResponseWriter, r *http.Request) {
	if !a.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid history id")
		return
	}
	var fp, content string
	if err := a.DB.QueryRow(`select file_path,content from config_histories where id=? and file_path like 'configs/singbox/%'`, id).Scan(&fp, &content); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "history entry not found")
		return
	}

	a.configApplyMu.Lock()
	defer a.configApplyMu.Unlock()

	normalized, err := a.buildNormalizedCustomSingBoxJSON(content)
	if err != nil {
		writeError(w, http.StatusBadRequest, "rollback_validation_failed", err.Error())
		return
	}
	if err := a.validateSingBoxConfigBytes(r.Context(), normalized); err != nil {
		writeError(w, http.StatusBadRequest, "rollback_validation_failed", err.Error())
		return
	}

	full := filepath.Join(a.DataDir, fp)
	prevFileBytes, prevFileErr := os.ReadFile(full)
	prevRuntimeBytes, prevRuntimeErr := os.ReadFile(singboxRuntimeConfigPath(a.DataDir))

	if err := a.writeTextFileDirect(fp, content); err != nil {
		writeError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	if err := a.prepareSingBoxRuntimeConfig(); err != nil {
		if prevFileErr == nil {
			_ = a.writeTextFileDirect(fp, string(prevFileBytes))
		}
		if prevRuntimeErr == nil {
			_ = a.writeTextFileDirect("configs/singbox/config.runtime.json", string(prevRuntimeBytes))
		}
		writeError(w, http.StatusBadRequest, "rollback_apply_failed", err.Error())
		return
	}
	if a.activeProxyCore() == "singbox" && a.Services.Status("singbox").Running {
		if _, err := a.Services.Restart(r.Context(), "singbox"); err != nil {
			if prevFileErr == nil {
				_ = a.writeTextFileDirect(fp, string(prevFileBytes))
			}
			if prevRuntimeErr == nil {
				_ = a.writeTextFileDirect("configs/singbox/config.runtime.json", string(prevRuntimeBytes))
			}
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
			_, _ = a.Services.Restart(rbCtx, "singbox")
			cancel()
			writeError(w, http.StatusInternalServerError, "rollback_restart_failed", err.Error())
			return
		}
	}
	if a.singboxConfigMode() == "custom" && a.setting(singboxAppliedUserConfigKey, "") == fp {
		a.saveLastGoodSingBoxCustom(fp, content)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"id": id, "file_path": fp}})
}

func (a *App) handleSingBoxValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
	}
	_ = decodeJSON(r, &req)
	if strings.TrimSpace(req.Content) != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(req.Content), &parsed); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": false, "error": err.Error()})
			return
		}
		if a.Services.Status("singbox").Installed {
			tmpDir, err := os.MkdirTemp("", "msf-sb-check-*")
			if err == nil {
				defer os.RemoveAll(tmpDir)
				tmpCfg := filepath.Join(tmpDir, "config.json")
				if os.WriteFile(tmpCfg, []byte(req.Content), 0o600) == nil {
					spec, specErr := a.Services.spec("singbox")
					if specErr == nil {
						out, cmdErr := combinedOutputWithTimeout(r.Context(), 10*time.Second, spec.Binary, "check", "-D", spec.Dir, "-c", tmpCfg)
						if cmdErr != nil {
							writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": false, "error": strings.TrimSpace(string(out))})
							return
						}
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": true})
		return
	}
	if err := a.validateSingBoxRuntimeConfig(context.WithoutCancel(r.Context())); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "valid": true})
}

func (a *App) handleSingBoxLogs(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 2000 {
			lines = n
		}
	}
	var out []string
	for _, rel := range []string{"logs/singbox.out.log", "logs/singbox.err.log"} {
		full := filepath.Join(a.DataDir, rel)
		if tail, err := tailFile(full, lines); err == nil {
			out = append(out, tail...)
		}
	}
	if len(out) > lines {
		out = out[len(out)-lines:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": map[string]any{"lines": out, "content": strings.Join(out, "\n")}})
}

func (a *App) singboxVersion() string {
	bin := a.currentSingBoxBinaryPath()
	if bin == "" {
		return ""
	}
	if _, err := os.Stat(bin); err != nil {
		return ""
	}
	out, err := combinedOutputWithTimeout(context.Background(), 3*time.Second, bin, "version")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "sing-box version ") {
			return strings.TrimSpace(line[len("sing-box version "):])
		}
		if line != "" {
			return line
		}
	}
	return ""
}

func (a *App) recordConfigHistory(rel, content, changedBy, note string) {
	if a == nil || a.DB == nil {
		return
	}
	now := nowString()
	_, _ = a.DB.Exec(`insert into config_histories(service,file_path,content,comment,created_by,created_at,updated_at) values(?,?,?,?,?,?,?)`, "singbox", rel, content, note, changedBy, now, now)
}
