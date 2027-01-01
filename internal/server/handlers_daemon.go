package server

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const defaultDaemonServiceName = "msf"

func (a *App) daemonServiceName() string {
	if a != nil && strings.TrimSpace(a.ServiceName) != "" {
		return strings.TrimSuffix(strings.TrimSpace(a.ServiceName), ".service")
	}
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if idx := strings.LastIndex(line, "/"); idx >= 0 {
					unit := strings.TrimSpace(line[idx+1:])
					if strings.HasSuffix(unit, ".service") && !strings.HasPrefix(unit, "msf-self-update-") {
						return strings.TrimSuffix(unit, ".service")
					}
				}
			}
		}
	}
	return defaultDaemonServiceName
}

func (a *App) daemonUnitName() string {
	return a.daemonServiceName() + ".service"
}

func (a *App) handleDaemonStatus(w http.ResponseWriter, r *http.Request) {
	payload := a.daemonStatusPayload()
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    payload,
		"status":  payload["status"],
		"running": payload["running"],
	})
}

func (a *App) handleDaemonRestart(w http.ResponseWriter, r *http.Request) {
	method := "exit-fallback"
	svcName := a.daemonServiceName()
	unitName := a.daemonUnitName()
	if daemonSystemctlUsableFor(unitName) {
		method = "systemd"
		go daemonRunAfterResponse(func() {
			_ = exec.Command("systemctl", "restart", svcName).Run()
		})
	} else {
		go daemonRunAfterResponse(func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = a.ShutdownRuntime(shutdownCtx)
			os.Exit(2)
		})
	}
	payload := a.daemonStatusPayload()
	payload["scheduled"] = true
	payload["method"] = method
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"action":  "restart",
		"data":    payload,
	})
}

func (a *App) handleDaemonStop(w http.ResponseWriter, r *http.Request) {
	method := "exit"
	svcName := a.daemonServiceName()
	unitName := a.daemonUnitName()
	if daemonSystemctlUsableFor(unitName) {
		method = "systemd"
		go daemonRunAfterResponse(func() {
			_ = exec.Command("systemctl", "stop", svcName).Run()
		})
	} else {
		go daemonRunAfterResponse(func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = a.ShutdownRuntime(shutdownCtx)
			os.Exit(0)
		})
	}
	payload := a.daemonStatusPayload()
	payload["scheduled"] = true
	payload["method"] = method
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"action":  "stop",
		"data":    payload,
	})
}

func (a *App) daemonStatusPayload() map[string]any {
	unitName := a.daemonUnitName()
	return map[string]any{
		"name":      a.daemonServiceName(),
		"status":    "running",
		"running":   true,
		"pid":       os.Getpid(),
		"version":   a.Version,
		"data_dir":  a.DataDir,
		"platform":  runtime.GOOS + "/" + runtime.GOARCH,
		"unit":      unitName,
		"systemd":   daemonSystemdStatusFor(unitName),
		"services":  a.enhancedServiceList(),
		"timestamp": time.Now().Format(time.RFC3339),
	}
}

func daemonRunAfterResponse(fn func()) {
	time.Sleep(300 * time.Millisecond)
	fn()
}

func daemonSystemdStatusFor(unitName string) map[string]any {
	svcName := strings.TrimSuffix(unitName, ".service")
	status := map[string]any{
		"unit":      unitName,
		"available": daemonSystemctlAvailable(),
		"installed": daemonSystemdUnitExistsFor(unitName),
		"active":    "unavailable",
		"enabled":   "unavailable",
	}
	if !daemonSystemctlAvailable() {
		return status
	}
	if out, err := combinedOutputWithTimeout(context.Background(), 1500*time.Millisecond, "systemctl", "is-active", svcName); err == nil || len(out) > 0 {
		status["active"] = strings.TrimSpace(string(out))
	}
	if out, err := combinedOutputWithTimeout(context.Background(), 1500*time.Millisecond, "systemctl", "is-enabled", svcName); err == nil || len(out) > 0 {
		status["enabled"] = strings.TrimSpace(string(out))
	}
	return status
}

func daemonSystemctlUsableFor(unitName string) bool {
	return daemonSystemctlAvailable() && daemonSystemdUnitExistsFor(unitName)
}

func daemonSystemctlAvailable() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return fileExists("/run/systemd/system")
}

func daemonSystemdUnitExistsFor(unitName string) bool {
	for _, dir := range []string{"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"} {
		if fileExists(filepath.Join(dir, unitName)) {
			return true
		}
	}
	return false
}
