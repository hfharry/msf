package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	localControlSockRelPath = "data/msf-control.sock"
	localControlAddrRelPath = "data/msf-control.addr"
)

// StartLocalControlSocket binds a local-only Unix Domain Socket so helper
// subcommands (such as `msf cloudflare-redirect`) can ask the running MSF
// supervisor to restart managed child processes without orphaning them.
func (a *App) StartLocalControlSocket() error {
	a.controlMu.Lock()
	defer a.controlMu.Unlock()
	if a.controlListener != nil {
		return nil
	}

	dataSubdir := filepath.Join(a.DataDir, "data")
	if err := os.MkdirAll(dataSubdir, 0o755); err != nil {
		return err
	}
	sockPath := filepath.Join(a.DataDir, localControlSockRelPath)
	var tempDir string
	// macOS AF_UNIX sun_path is capped at 104 bytes; fall back to a private
	// short directory under /tmp when DataDir is deep (e.g. t.TempDir()).
	if len(sockPath) > 90 {
		dir, err := os.MkdirTemp("/tmp", "msf-ctl-*")
		if err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return err
		}
		tempDir = dir
		sockPath = filepath.Join(dir, "ctl.sock")
	} else {
		_ = os.Remove(sockPath)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return err
	}

	addrPath := filepath.Join(a.DataDir, localControlAddrRelPath)
	if err := writeFileAtomicInDir(addrPath, []byte(sockPath+"\n"), 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return err
	}

	controlMux := http.NewServeMux()
	controlMux.HandleFunc("POST /control/v1/mosdns/restart", a.handleLocalControlMosDNSRestart)

	srv := &http.Server{
		Handler:           controlMux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	a.controlListener = ln
	a.controlServer = srv
	a.controlSockPath = sockPath
	a.controlTempDir = tempDir

	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			log.Printf("local control socket error: %v", serveErr)
		}
	}()
	return nil
}

func (a *App) closeLocalControlSocket() {
	a.controlMu.Lock()
	srv := a.controlServer
	ln := a.controlListener
	sockPath := a.controlSockPath
	tempDir := a.controlTempDir
	a.controlServer = nil
	a.controlListener = nil
	a.controlSockPath = ""
	a.controlTempDir = ""
	a.controlMu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if sockPath != "" {
		_ = os.Remove(sockPath)
	}
	if tempDir != "" {
		_ = os.RemoveAll(tempDir)
	}
	_ = os.Remove(filepath.Join(a.DataDir, localControlAddrRelPath))
}

func (a *App) handleLocalControlMosDNSRestart(w http.ResponseWriter, r *http.Request) {
	a.configApplyMu.Lock()
	defer a.configApplyMu.Unlock()

	status := a.Services.Status("mosdns")
	if !status.Running && status.Status != "starting" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"restarted": false})
		return
	}
	if _, err := a.Services.Restart(r.Context(), "mosdns"); err != nil {
		writeError(w, http.StatusInternalServerError, "mosdns_restart_failed", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"restarted": true})
}
