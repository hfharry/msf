package server

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestServiceStartReportsNewStdoutFailure(t *testing.T) {
	app := newTestApp(t)
	installTestMihomoBinary(t, app, "echo 'level=fatal msg=proxy group member not found'\nexit 1\n")

	_, err := app.Services.Start(context.Background(), "mihomo")
	if err == nil || !strings.Contains(err.Error(), "proxy group member not found") {
		t.Fatalf("stdout startup failure should be returned, got %v", err)
	}
}

func TestRemovePIDFileOnlyRemovesOwnedProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.pid")
	if err := os.WriteFile(path, []byte("222"), 0644); err != nil {
		t.Fatal(err)
	}
	removePIDFileIfMatches(path, 111)
	if got := readPID(path); got != 222 {
		t.Fatalf("old process cleanup removed replacement PID: got %d", got)
	}
	removePIDFileIfMatches(path, 222)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("owned PID file should be removed, stat err=%v", err)
	}
}

func TestProcessZombieCrossHandlesSpacesAndParenthesesInComm(t *testing.T) {
	oldRoot := processProcRoot
	root := t.TempDir()
	processProcRoot = root
	t.Cleanup(func() { processProcRoot = oldRoot })
	pidDir := filepath.Join(root, "123")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("123 (worker name)) Z 1 2 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !processZombieCross(123) {
		t.Fatal("zombie process was treated as alive")
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("123 (worker name)) S 1 2 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if processZombieCross(123) {
		t.Fatal("running process was treated as zombie")
	}
}

func TestServiceManagerShutdownBlocksNewChildren(t *testing.T) {
	app := newTestApp(t)
	app.Services.startupProbe = nil // Fixture does not bind the managed config ports.
	installTestMihomoBinary(t, app, "trap 'exit 0' TERM\nwhile :; do sleep 1; done\n")
	if _, err := app.Services.Start(context.Background(), "mihomo"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := app.Services.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if app.Services.Status("mihomo").Running {
		t.Fatal("mihomo remained running after service-manager shutdown")
	}
	if _, err := app.Services.Start(context.Background(), "mihomo"); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("service restarted during shutdown: %v", err)
	}
}

func TestServiceManagerConcurrentOperationsDoNotBlockAcrossServices(t *testing.T) {
	app := newTestApp(t)
	defer app.Services.Shutdown(context.Background())
	installTestMihomoBinary(t, app, "trap 'exit 0' TERM\nwhile :; do sleep 1; done\n")
	installTestMosDNSBinary(t, app, "trap 'exit 0' TERM\nwhile :; do sleep 1; done\n")

	entered := make(chan struct{})
	release := make(chan struct{})
	app.Services.startupProbe = func(name, _ string) *startupProbe {
		if name == "mihomo" {
			return &startupProbe{target: "blocked-mihomo", timeout: 5 * time.Second, ready: func(int) bool {
				select {
				case <-entered:
				default:
					close(entered)
				}
				<-release
				return true
			}}
		}
		return nil
	}

	mihomoDone := make(chan error, 1)
	go func() {
		_, err := app.Services.Start(context.Background(), "mihomo")
		mihomoDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("mihomo probe never started")
	}

	startMos := time.Now()
	st, err := app.Services.Start(context.Background(), "mosdns")
	if err != nil || !st.Running {
		close(release)
		t.Fatalf("mosdns blocked or failed while mihomo was starting: st=%+v err=%v", st, err)
	}
	if elapsed := time.Since(startMos); elapsed > 2*time.Second {
		close(release)
		t.Fatalf("mosdns start took too long (%s) while mihomo was starting", elapsed)
	}

	close(release)
	if err := <-mihomoDone; err != nil {
		t.Fatalf("mihomo start failed: %v", err)
	}
}

func TestStopInterruptsPendingStartupImmediately(t *testing.T) {
	app := newTestApp(t)
	defer app.Services.Shutdown(context.Background())
	installTestMihomoBinary(t, app, "trap 'exit 0' TERM\nwhile :; do sleep 1; done\n")

	entered := make(chan struct{})
	app.Services.startupProbe = func(name, _ string) *startupProbe {
		return &startupProbe{target: "never-ready", timeout: 10 * time.Second, ready: func(int) bool {
			select {
			case <-entered:
			default:
				close(entered)
			}
			return false
		}}
	}

	startErr := make(chan error, 1)
	go func() {
		_, err := app.Services.Start(context.Background(), "mihomo")
		startErr <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("startup probe did not enter")
	}

	stopStart := time.Now()
	if _, err := app.Services.Stop(context.Background(), "mihomo"); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if elapsed := time.Since(stopStart); elapsed > 3*time.Second {
		t.Fatalf("Stop took %s waiting for pending startup", elapsed)
	}
	select {
	case err := <-startErr:
		if err == nil {
			t.Fatal("expected cancelled Start to return an error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pending Start did not abort after Stop")
	}
}

func TestStartupTimeoutReapsNonExecWrapperProcessGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process groups only")
	}
	app := newTestApp(t)
	defer app.Services.Shutdown(context.Background())
	grandchildPIDFile := filepath.Join(t.TempDir(), "grandchild.pid")
	script := "sleep 30 &\necho $! > '" + grandchildPIDFile + "'\nwait\n"
	installTestMihomoBinary(t, app, script)

	app.Services.startupProbe = func(string, string) *startupProbe {
		return &startupProbe{target: "always-fail", timeout: 300 * time.Millisecond, ready: func(int) bool { return false }}
	}
	if _, err := app.Services.Start(context.Background(), "mihomo"); err == nil {
		t.Fatal("expected startup timeout error")
	}
	raw, err := os.ReadFile(grandchildPIDFile)
	if err != nil {
		t.Fatalf("grandchild PID file missing: %v", err)
	}
	gcPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || gcPID <= 0 {
		t.Fatalf("invalid grandchild PID %q: %v", string(raw), err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(gcPID, 0); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(gcPID, syscall.SIGKILL)
	t.Fatalf("grandchild pid=%d survived startup timeout cleanup", gcPID)
}
