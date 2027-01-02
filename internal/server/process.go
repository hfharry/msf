package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ServiceManager struct {
	// Per-service locks isolate MosDNS and Mihomo lifecycle operations while
	// sm.mu stays a short leaf lock. Lock order is always svcLock(name) -> sm.mu.
	svcLocks      map[string]*sync.Mutex
	launchCancels map[string]chan struct{}
	cancelEpoch   map[string]uint64
	starting      sync.Map
	startupProbe  func(string, string) *startupProbe
	app           *App
	mu            sync.Mutex
	procs         map[string]*exec.Cmd
	// Each pending timer belongs to a single service and is invalidated by a stop.
	restartTimers map[string]*time.Timer
	lastBackoff   map[string]time.Duration
	// deliberateStop marks services being stopped on purpose (Stop/Restart/
	// StopAll).  StopAll stops without flipping the persisted desired state,
	// so the waiter cannot rely on "desired" alone to tell an accidental
	// death from an intentional one.
	deliberateStop map[string]bool
	shuttingDown   bool
}

// autoRestart timing: wait before the first revival attempt, the ceiling for
// exponential backoff, and the uptime a process must reach for its backoff to
// reset (a process that survived this long and then died is a fresh incident,
// not a crash loop).
const (
	autoRestartInitialBackoff = time.Second
	autoRestartMaxBackoff     = time.Minute
	autoRestartStableUptime   = 2 * time.Minute
)

var processProcRoot = "/proc"

type ServiceStatus struct {
	Name        string  `json:"name"`
	DisplayName string  `json:"display_name"`
	Installed   bool    `json:"installed"`
	Running     bool    `json:"running"`
	PID         int     `json:"pid,omitempty"`
	Status      string  `json:"status"`
	Version     string  `json:"version,omitempty"`
	Uptime      int64   `json:"uptime,omitempty"`
	Memory      int64   `json:"memory,omitempty"`
	CPU         float64 `json:"cpu,omitempty"`
	BinaryPath  string  `json:"binary_path,omitempty"`
	ConfigPath  string  `json:"config_path,omitempty"`
	LogPath     string  `json:"log_path,omitempty"`
	Error       string  `json:"error,omitempty"`
}

func NewServiceManager(app *App) *ServiceManager {
	return &ServiceManager{
		svcLocks:       map[string]*sync.Mutex{},
		launchCancels:  map[string]chan struct{}{},
		cancelEpoch:    map[string]uint64{},
		startupProbe:   configuredStartupProbe,
		app:            app,
		procs:          map[string]*exec.Cmd{},
		restartTimers:  map[string]*time.Timer{},
		lastBackoff:    map[string]time.Duration{},
		deliberateStop: map[string]bool{},
	}
}

func (sm *ServiceManager) serviceLock(name string) *sync.Mutex {
	name = normalizeServiceName(name)
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.svcLocks == nil {
		sm.svcLocks = map[string]*sync.Mutex{}
	}
	lock := sm.svcLocks[name]
	if lock == nil {
		lock = &sync.Mutex{}
		sm.svcLocks[name] = lock
	}
	return lock
}

func (sm *ServiceManager) cancelLaunchLocked(name string) {
	sm.cancelEpoch[name]++
	if ch := sm.launchCancels[name]; ch != nil {
		delete(sm.launchCancels, name)
		close(ch)
	}
}

func (sm *ServiceManager) List() []ServiceStatus {
	list := []ServiceStatus{sm.Status("mosdns")}
	if core := sm.app.activeProxyCore(); core != "none" {
		list = append(list, sm.Status(core))
	}
	return list
}

func (sm *ServiceManager) ListAll() []ServiceStatus {
	return []ServiceStatus{sm.Status("mosdns"), sm.Status("mihomo"), sm.Status("singbox")}
}

func (sm *ServiceManager) Status(name string) ServiceStatus {
	spec, err := sm.spec(name)
	if err != nil {
		return ServiceStatus{Name: name, Status: "unknown", Error: err.Error()}
	}
	status := ServiceStatus{Name: name, DisplayName: spec.DisplayName, BinaryPath: spec.Binary, ConfigPath: spec.Config, LogPath: spec.Stdout}
	if _, err := os.Stat(spec.Binary); err == nil {
		status.Installed = true
	}
	pid := readPID(spec.PIDFile)
	if pid > 0 && processAliveCross(pid) {
		status.PID = pid
		if val, ok := sm.starting.Load(normalizeServiceName(name)); ok {
			if startingPID, _ := val.(int64); startingPID == int64(pid) {
				status.Status = "starting"
				return status
			}
		}
		status.Running = true
		status.Status = "running"
		if metrics, ok := processResourceSnapshot(pid); ok {
			status.Uptime = metrics.Uptime
			status.Memory = metrics.Memory
			status.CPU = metrics.CPU
		}
		if status.Uptime <= 0 {
			if info, err := os.Stat(spec.PIDFile); err == nil {
				status.Uptime = int64(time.Since(info.ModTime()).Seconds())
			}
		}
		return status
	}
	status.Status = "stopped"
	return status
}

func (sm *ServiceManager) Start(ctx context.Context, name string) (ServiceStatus, error) {
	name = normalizeServiceName(name)
	lock := sm.serviceLock(name)
	lock.Lock()
	defer lock.Unlock()
	return sm.startWithServiceLock(ctx, name)
}

func (sm *ServiceManager) startWithServiceLock(ctx context.Context, name string) (ServiceStatus, error) {
	if err := ctx.Err(); err != nil {
		return sm.Status(name), err
	}
	sm.mu.Lock()
	shuttingDown := sm.shuttingDown
	startEpoch := sm.cancelEpoch[name]
	sm.mu.Unlock()
	if shuttingDown {
		return sm.Status(name), errors.New("service manager is shutting down")
	}
	spec, err := sm.spec(name)
	if err != nil {
		return sm.Status(name), err
	}
	if st := sm.Status(name); st.Running {
		if sm.startupProbe != nil {
			if probe := sm.startupProbe(name, spec.Config); probe != nil && !probe.ready(st.PID) {
				return st, fmt.Errorf("%s is running but not ready on %s", name, probe.target)
			}
		}
		sm.setDesired(name, true)
		sm.app.afterServiceStart(name)
		return st, nil
	}
	if _, err := os.Stat(spec.Binary); err != nil {
		return sm.Status(name), fmt.Errorf("%s binary not installed at %s", name, spec.Binary)
	}
	if name == "mihomo" || name == "proxy" {
		if err := sm.app.prepareMihomoRuntimeConfig(); err != nil {
			return sm.Status(name), fmt.Errorf("prepare Mihomo runtime policy: %w", err)
		}
	}
	if name == "singbox" {
		if err := sm.app.prepareSingBoxRuntimeConfig(); err != nil {
			return sm.Status(name), fmt.Errorf("prepare Sing-Box runtime config: %w", err)
		}
	}
	if name == "mosdns" {
		dns53 := setupDNS53Preflight(ctx, collectSetupPortListeners(ctx, []int{53}), true)
		if dns53.Status == "blocked" {
			return sm.Status(name), fmt.Errorf("mosdns cannot bind 53: %s", dns53.Message)
		}
	}
	var probe *startupProbe
	if sm.startupProbe != nil {
		probe = sm.startupProbe(name, spec.Config)
	}
	if err := os.MkdirAll(filepath.Dir(spec.Stdout), 0755); err != nil {
		return sm.Status(name), err
	}
	stdout, err := os.OpenFile(spec.Stdout, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return sm.Status(name), err
	}
	stderr, err := os.OpenFile(spec.Stderr, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		stdout.Close()
		return sm.Status(name), err
	}
	stdoutOffset := openedFileSize(stdout)
	stderrOffset := openedFileSize(stderr)
	// Managed services must outlive the HTTP request that triggered them.
	// Stop/Restart owns shutdown through PID files and process signals.
	cmd := exec.CommandContext(context.Background(), spec.Binary, spec.Args...)
	cmd.Dir = spec.Dir
	cmd.Env = childServiceEnv(os.Environ())
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if runtime.GOOS != "windows" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	if err := cmd.Start(); err != nil {
		stdout.Close()
		stderr.Close()
		return sm.Status(name), err
	}
	if probe != nil {
		sm.starting.Store(name, int64(cmd.Process.Pid))
		defer sm.starting.Delete(name)
	}
	if err := atomicWriteAssistantFile(spec.PIDFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0644); err != nil {
		// No waiter owns this child yet. Reap its group before releasing the service lock.
		killErr := signalManagedProcess(cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		stdout.Close()
		stderr.Close()
		return sm.Status(name), fmt.Errorf("record %s PID: %w", name, errors.Join(err, killErr))
	}
	sm.mu.Lock()
	if sm.shuttingDown || sm.cancelEpoch[name] != startEpoch {
		sm.mu.Unlock()
		_ = signalManagedProcess(cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		removePIDFileIfMatches(spec.PIDFile, cmd.Process.Pid)
		stdout.Close()
		stderr.Close()
		if sm.shuttingDown {
			return sm.Status(name), errors.New("service manager is shutting down")
		}
		return sm.Status(name), errors.New("startup cancelled")
	}
	cancelCh := make(chan struct{})
	sm.procs[name] = cmd
	sm.launchCancels[name] = cancelCh
	delete(sm.deliberateStop, name)
	sm.mu.Unlock()
	defer func() {
		sm.mu.Lock()
		if sm.launchCancels[name] == cancelCh {
			delete(sm.launchCancels, name)
		}
		sm.mu.Unlock()
	}()
	startedAt := time.Now()
	waitDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		uptime := time.Since(startedAt)
		stdout.Close()
		stderr.Close()
		close(waitDone)
		sm.mu.Lock()
		// A restart may already have installed a replacement while we waited.
		if sm.procs[name] != cmd {
			sm.mu.Unlock()
			return
		}
		delete(sm.procs, name)
		removePIDFileIfMatches(spec.PIDFile, cmd.Process.Pid)
		deliberate := sm.deliberateStop[name]
		delete(sm.deliberateStop, name)
		if deliberate || sm.shuttingDown || sm.app.setting(serviceDesiredKey(name), "") != "true" {
			sm.mu.Unlock()
			return
		}
		if uptime >= autoRestartStableUptime {
			delete(sm.lastBackoff, name)
		}
		sm.scheduleRestartLocked(name)
		sm.mu.Unlock()
	}()
	ready, startErr := waitForStartup(waitDone, cancelCh, cmd.Process.Pid, probe)
	if startErr != nil {
		// Kill the whole managed process group so non-exec wrappers leave no orphan children.
		if err := signalManagedProcess(cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) && !errors.Is(err, syscall.ESRCH) {
			return sm.Status(name), errors.Join(startErr, err)
		}
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
			return sm.Status(name), fmt.Errorf("%w; child did not exit", startErr)
		}
	}
	if !ready {
		removePIDFileIfMatches(spec.PIDFile, cmd.Process.Pid)
	}
	sm.starting.Delete(name)
	st := sm.Status(name)
	if ready && st.Running && st.PID == cmd.Process.Pid {
		sm.setDesired(name, true)
		sm.app.afterServiceStart(name)
		return st, nil
	}
	lines := make([]string, 0, 8)
	for _, item := range []struct {
		path   string
		offset int64
	}{{spec.Stdout, stdoutOffset}, {spec.Stderr, stderrOffset}} {
		if part, err := tailFileSince(item.path, item.offset, 8); err == nil {
			lines = append(lines, part...)
		}
	}
	if len(lines) > 8 {
		lines = lines[len(lines)-8:]
	}
	if startErr == nil {
		startErr = errors.New("exited after start")
	}
	if len(lines) > 0 {
		return st, fmt.Errorf("%s %w: %s", name, startErr, strings.Join(lines, "\n"))
	}
	return st, fmt.Errorf("%s %w", name, startErr)
}

func (sm *ServiceManager) Stop(ctx context.Context, name string) (ServiceStatus, error) {
	return sm.stop(ctx, name, true)
}

func (sm *ServiceManager) stop(ctx context.Context, name string, persistDesired bool) (ServiceStatus, error) {
	name = normalizeServiceName(name)
	// Signal any pending startup to abort before waiting on the service lock.
	sm.mu.Lock()
	sm.deliberateStop[name] = true
	sm.cancelRestartLocked(name)
	delete(sm.lastBackoff, name)
	sm.cancelLaunchLocked(name)
	sm.mu.Unlock()
	lock := sm.serviceLock(name)
	lock.Lock()
	defer lock.Unlock()
	return sm.stopWithServiceLock(ctx, name, persistDesired)
}

func (sm *ServiceManager) cancelRestartLocked(name string) {
	if timer := sm.restartTimers[name]; timer != nil {
		timer.Stop()
		delete(sm.restartTimers, name)
	}
}

func (sm *ServiceManager) stopWithServiceLock(ctx context.Context, name string, persistDesired bool) (ServiceStatus, error) {
	spec, err := sm.spec(name)
	if err != nil {
		return sm.Status(name), err
	}
	// Mark the intent before signaling so the exit waiter treats the death
	// as deliberate and never queues an auto-restart — even when the desired
	// state intentionally stays "true" (StopAll / restart flows).
	sm.mu.Lock()
	sm.deliberateStop[name] = true
	sm.mu.Unlock()
	pid := readPID(spec.PIDFile)
	if pid <= 0 {
		if persistDesired {
			sm.setDesired(name, false)
		}
		return sm.Status(name), nil
	}
	if !processAliveCross(pid) {
		_ = os.Remove(spec.PIDFile)
		if persistDesired {
			sm.setDesired(name, false)
		}
		return sm.Status(name), nil
	}
	termErr := signalManagedProcess(pid, syscall.SIGTERM)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !processAliveCross(pid) {
			_ = os.Remove(spec.PIDFile)
			if persistDesired {
				sm.setDesired(name, false)
			}
			return sm.Status(name), nil
		}
		select {
		case <-ctx.Done():
			return sm.Status(name), ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	killErr := signalManagedProcess(pid, syscall.SIGKILL)
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if !processAliveCross(pid) {
			_ = os.Remove(spec.PIDFile)
			if persistDesired {
				sm.setDesired(name, false)
			}
			return sm.Status(name), nil
		}
		select {
		case <-ctx.Done():
			return sm.Status(name), ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if killErr != nil {
		return sm.Status(name), fmt.Errorf("failed to stop %s process %d: SIGTERM=%v SIGKILL=%w", name, pid, termErr, killErr)
	}
	return sm.Status(name), fmt.Errorf("failed to stop %s process %d after SIGKILL", name, pid)
}

func (sm *ServiceManager) Restart(ctx context.Context, name string) (ServiceStatus, error) {
	name = normalizeServiceName(name)
	sm.mu.Lock()
	sm.cancelLaunchLocked(name)
	sm.mu.Unlock()
	lock := sm.serviceLock(name)
	lock.Lock()
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return sm.Status(name), err
	}
	st, err := sm.stopWithServiceLock(ctx, name, false)
	if err != nil {
		// A signal may already have arrived. Keep recovery enabled if the
		// service was still desired and exits after the caller gives up.
		sm.mu.Lock()
		delete(sm.deliberateStop, name)
		sm.mu.Unlock()
		return st, err
	}
	// Keep a pending retry until the replacement is running. A launch
	// failure before cmd.Start has no exit waiter to schedule recovery.
	st, err = sm.startWithServiceLock(ctx, name)
	sm.mu.Lock()
	if err == nil {
		sm.cancelRestartLocked(name)
	} else if sm.app.setting(serviceDesiredKey(name), "") == "true" {
		sm.scheduleRestartLocked(name)
	}
	sm.mu.Unlock()
	return st, err
}

func (sm *ServiceManager) StopAll(ctx context.Context) error {
	var errs []string
	for _, name := range []string{"mosdns", "mihomo", "singbox"} {
		if _, err := sm.stop(ctx, name, false); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// MarkShuttingDown immediately flips shuttingDown and cancels pending restarts
// and startup probes as soon as SIGTERM arrives, preventing false crash-restart
// timers during the HTTP drain window before ShutdownRuntime stops children.
func (sm *ServiceManager) MarkShuttingDown() {
	sm.mu.Lock()
	sm.shuttingDown = true
	for name := range sm.restartTimers {
		sm.cancelRestartLocked(name)
	}
	for name := range sm.launchCancels {
		sm.cancelLaunchLocked(name)
	}
	sm.mu.Unlock()
}

// Shutdown prevents pending crash-recovery loops and concurrent API calls from
// starting new children while the parent process exits. StopAll remains
// reusable by factory-reset flows that intentionally restart services later.
func (sm *ServiceManager) Shutdown(ctx context.Context) error {
	sm.MarkShuttingDown()
	return sm.StopAll(ctx)
}

func (sm *ServiceManager) StartEnabled(ctx context.Context) []string {
	var errs []string
	for _, name := range []string{"mosdns", "mihomo", "singbox"} {
		if sm.app.setting(serviceDesiredKey(name), "") != "true" {
			continue
		}
		if _, err := sm.Start(ctx, name); err != nil {
			msg := fmt.Sprintf("failed to restore %s service: %v", name, err)
			log.Print(msg)
			errs = append(errs, msg)
			// Pre-cmd.Start failures have no cmd.Wait goroutine; schedule a
			// backoff retry so transient startup blockers self-heal.
			sm.mu.Lock()
			if !sm.shuttingDown && sm.app.setting(serviceDesiredKey(name), "") == "true" {
				sm.scheduleRestartLocked(name)
			}
			sm.mu.Unlock()
		}
	}
	return errs
}

func childServiceEnv(base []string) []string {
	if runtime.GOOS != "linux" {
		return base
	}
	for _, kv := range base {
		if strings.HasPrefix(kv, "GOMEMLIMIT=") {
			return base
		}
	}
	out := make([]string, len(base), len(base)+1)
	copy(out, base)
	return append(out, "GOMEMLIMIT=384MiB")
}

// A failed launch and an exit just beyond the startup window share one
// escalation sequence. The waiter and the timer can both observe a failed
// launch, so only the first to schedule the retry advances the delay.
func (sm *ServiceManager) scheduleRestartLocked(name string) {
	if sm.shuttingDown || sm.restartTimers[name] != nil {
		return
	}
	delay := min(autoRestartMaxBackoff, max(autoRestartInitialBackoff, sm.lastBackoff[name]*2))
	sm.lastBackoff[name] = delay
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		lock := sm.serviceLock(name)
		lock.Lock()
		defer lock.Unlock()
		sm.mu.Lock()
		if sm.restartTimers[name] != timer {
			sm.mu.Unlock()
			return
		}
		delete(sm.restartTimers, name)
		shouldStart := !sm.shuttingDown && sm.app.setting(serviceDesiredKey(name), "") == "true" && !sm.Status(name).Running
		sm.mu.Unlock()
		if !shouldStart {
			return
		}
		if _, err := sm.startWithServiceLock(context.Background(), name); err != nil {
			sm.mu.Lock()
			sm.scheduleRestartLocked(name)
			nextWait := sm.lastBackoff[name].String()
			sm.mu.Unlock()
			sm.app.LogError("server/process.go", "子服务自动重启失败，继续退避重试", map[string]any{
				"service": name, "error": err.Error(), "next_wait": nextWait,
			})
			return
		}
		sm.app.afterServiceAutoRestart(name)
		sm.app.LogInfo("server/process.go", "子服务意外退出后已自动重启", map[string]any{
			"service": name, "waited": delay.String(),
		})
	})
	sm.restartTimers[name] = timer
}

func (sm *ServiceManager) setDesired(name string, enabled bool) {
	value := "false"
	if enabled {
		value = "true"
	}
	sm.app.setSetting(serviceDesiredKey(name), value)
}

func serviceDesiredKey(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "proxy", "clash":
		name = "mihomo"
	case "sing-box", "singbox":
		name = "singbox"
	}
	return "service." + name + ".enabled"
}

func (a *App) activeProxyCore() string {
	if a == nil || a.DB == nil {
		return "mihomo"
	}
	var core string
	if err := a.DB.QueryRow(`select coalesce(proxy_core,'mihomo') from system_setups order by id desc limit 1`).Scan(&core); err != nil {
		return "mihomo"
	}
	return normalizeProxyCore(core)
}

func (a *App) activeProxyCoreOrDefault() string {
	core := a.activeProxyCore()
	if core == "singbox" {
		return "singbox"
	}
	return "mihomo"
}

func normalizeProxyCore(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "singbox", "sing-box":
		return "singbox"
	case "none", "disabled":
		return "none"
	default:
		return "mihomo"
	}
}

func singboxRuntimeConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "configs", "singbox", "config.runtime.json")
}

func (a *App) prepareSingBoxRuntimeConfig() error {
	// Expanded in WP-18 with full Mihomo->Sing-Box compilation and custom JSON normalization.
	return nil
}

type serviceSpec struct {
	DisplayName string
	Binary      string
	Args        []string
	Dir         string
	Config      string
	Stdout      string
	Stderr      string
	PIDFile     string
}

func (sm *ServiceManager) spec(name string) (serviceSpec, error) {
	root := sm.app.DataDir
	switch normalizeServiceName(name) {
	case "mihomo":
		bin := sm.app.currentMihomoBinaryPath()
		cfg := mihomoRuntimeConfigPath(root)
		return serviceSpec{
			DisplayName: "Mihomo",
			Binary:      bin,
			Args:        []string{"-d", filepath.Join(root, "configs/mihomo"), "-f", cfg},
			Dir:         filepath.Join(root, "configs/mihomo"),
			Config:      cfg,
			Stdout:      filepath.Join(root, "logs/mihomo.out.log"),
			Stderr:      filepath.Join(root, "logs/mihomo.err.log"),
			PIDFile:     filepath.Join(root, "data/mihomo.pid"),
		}, nil
	case "singbox":
		bin := sm.app.currentSingBoxBinaryPath()
		cfgDir := filepath.Join(root, "configs/singbox")
		cfg := singboxRuntimeConfigPath(root)
		return serviceSpec{
			DisplayName: "Sing-Box",
			Binary:      bin,
			Args:        []string{"run", "-D", cfgDir, "-c", cfg},
			Dir:         cfgDir,
			Config:      cfg,
			Stdout:      filepath.Join(root, "logs/singbox.out.log"),
			Stderr:      filepath.Join(root, "logs/singbox.err.log"),
			PIDFile:     filepath.Join(root, "data/singbox.pid"),
		}, nil
	case "mosdns":
		bin := firstExisting(
			filepath.Join(root, "data/binaries/mosdns/mosdns"),
			filepath.Join(root, "data/binaries/mosdns/latest/mosdns"),
		)
		cfgDir := filepath.Join(root, "configs/mosdns")
		return serviceSpec{
			DisplayName: "MosDNS",
			Binary:      bin,
			Args:        []string{"start", "--dir", cfgDir},
			Dir:         cfgDir,
			Config:      filepath.Join(cfgDir, "config.yaml"),
			Stdout:      filepath.Join(root, "logs/mosdns.out.log"),
			Stderr:      filepath.Join(root, "logs/mosdns.err.log"),
			PIDFile:     filepath.Join(root, "data/mosdns.pid"),
		}, nil
	default:
		return serviceSpec{}, fmt.Errorf("unknown service %s", name)
	}
}

func (a *App) currentMihomoBinaryPath() string {
	root := filepath.Join(a.DataDir, "data", "binaries", "mihomo")
	return firstExisting(
		filepath.Join(root, "mihomo"),
		filepath.Join(root, "latest", "mihomo"),
		filepath.Join(root, "mihomo-linux-amd64"),
	)
}

func (a *App) currentSingBoxBinaryPath() string {
	root := filepath.Join(a.DataDir, "data", "binaries", "singbox")
	return firstExisting(
		filepath.Join(root, "sing-box"),
		filepath.Join(root, "singbox"),
		filepath.Join(root, "latest", "sing-box"),
	)
}

func firstExisting(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return paths[0]
}

func readPID(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

func removePIDFileIfMatches(path string, pid int) {
	if readPID(path) == pid {
		_ = os.Remove(path)
	}
}

func openedFileSize(file *os.File) int64 {
	if info, err := file.Stat(); err == nil {
		return info.Size()
	}
	return 0
}

func processAliveCross(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	if proc.Signal(syscall.Signal(0)) != nil {
		return false
	}
	return runtime.GOOS != "linux" || !processZombieCross(pid)
}

func processZombieCross(pid int) bool {
	body, err := os.ReadFile(filepath.Join(processProcRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	// /proc/<pid>/stat starts with "pid (comm) state" and comm may contain
	// spaces or parentheses, so locate the final closing parenthesis.
	text := string(body)
	end := strings.LastIndex(text, ") ")
	return end >= 0 && len(text) > end+2 && text[end+2] == 'Z'
}

func tailFile(path string, maxLines int) ([]string, error) {
	return tailFileSince(path, 0, maxLines)
}

func tailFileSince(path string, offset int64, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if offset > info.Size() {
		offset = 0
	}
	if offset < 0 {
		return nil, fmt.Errorf("negative log offset: %d", offset)
	}
	return readLogTail(f, offset, info.Size(), maxLines)
}

// readLogTail reads only the blocks needed for the requested tail. size is a
// snapshot: concurrent appends are picked up by the next read.
func readLogTail(r io.ReaderAt, offset, size int64, maxLines int) ([]string, error) {
	if maxLines <= 0 || size <= offset {
		return []string{}, nil
	}
	const blockSize = 32 * 1024
	var blocks [][]byte
	newlines := 0
	for end := size; end > offset && newlines <= maxLines; {
		start := max(offset, end-blockSize)
		block := make([]byte, end-start)
		n, err := r.ReadAt(block, start)
		if err != nil {
			// A concurrent truncation invalidates this snapshot. Do not return
			// a mixture of the old tail and the newly truncated file.
			return nil, err
		}
		block = block[:n]
		blocks = append(blocks, block)
		newlines += bytes.Count(block, []byte{'\n'})
		end = start
	}
	var data []byte
	for i := len(blocks) - 1; i >= 0; i-- {
		data = append(data, blocks[i]...)
	}
	parts := bytes.Split(data, []byte{'\n'})
	if len(parts[len(parts)-1]) == 0 {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > maxLines {
		parts = parts[len(parts)-maxLines:]
	}
	lines := make([]string, len(parts))
	for i, line := range parts {
		lines[i] = string(bytes.TrimSuffix(line, []byte{'\r'}))
	}
	return lines, nil
}
