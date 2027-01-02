package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	localControlSockRelPath = "data/msf-control.sock"
	localControlAddrRelPath = "data/msf-control.addr"
)

// ErrLocalControlUnavailable indicates that no running MSF supervisor is
// reachable via the local Unix Domain Socket for the given dataDir.
var ErrLocalControlUnavailable = errors.New("msf local control socket is not available")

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
	controlMux.HandleFunc("POST /control/v1/proxy/switch-core", a.handleLocalControlProxyCoreSwitch)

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

func (a *App) handleLocalControlProxyCoreSwitch(w http.ResponseWriter, r *http.Request) {
	var req SwitchProxyCoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	res, err := a.SwitchProxyCore(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "proxy_core_switch_failed", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// RequestLocalProxyCoreSwitch delegates a proxy-core hot-switch request to the
// running MSF supervisor over its local Unix Domain Socket so child processes
// stay supervised under the daemon's ServiceManager.
func RequestLocalProxyCoreSwitch(ctx context.Context, dataDir string, req SwitchProxyCoreRequest) (*SwitchProxyCoreResult, error) {
	addrBytes, err := os.ReadFile(filepath.Join(dataDir, localControlAddrRelPath))
	if err != nil {
		return nil, ErrLocalControlUnavailable
	}
	sockPath := strings.TrimSpace(string(addrBytes))
	if sockPath == "" {
		return nil, ErrLocalControlUnavailable
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	dialed := false
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			conn, dErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, "unix", sockPath)
			if dErr == nil {
				dialed = true
			}
			return conn, dErr
		},
	}
	defer transport.CloseIdleConnections()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/control/v1/proxy/switch-core", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	client := &http.Client{Transport: transport}
	resp, err := client.Do(httpReq)
	if err != nil {
		if !dialed {
			return nil, fmt.Errorf("%w: %v", ErrLocalControlUnavailable, err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var errResp struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &errResp) == nil && strings.TrimSpace(errResp.Error) != "" {
			return nil, errors.New(strings.TrimSpace(errResp.Error))
		}
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return nil, fmt.Errorf("local control switch-core failed: %s", msg)
	}
	var res SwitchProxyCoreResult
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("decode local control switch-core response: %w", err)
	}
	return &res, nil
}
