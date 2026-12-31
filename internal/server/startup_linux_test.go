//go:build linux

package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run as the managed child. Opening the port intentionally takes longer than
// the old process-alive check. No traffic leaves the test host.
func TestStartupChild(t *testing.T) {
	addr := os.Getenv("MSF_TEST_STARTUP_ADDR")
	if addr == "" {
		t.Skip("subprocess only")
	}
	time.Sleep(550 * time.Millisecond)
	listener, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	time.Sleep(15 * time.Second)
}

func TestLinuxStartupReadiness(t *testing.T) {
	for _, mode := range []string{"slow", "foreign", "exit", "dns-exit"} {
		t.Run(mode, func(t *testing.T) {
			a := newTestApp(t)
			defer a.Services.Shutdown(context.Background())
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			port := ln.Addr().(*net.TCPAddr).Port
			name := "mihomo"
			if mode == "dns-exit" {
				name = "mosdns"
				cfg := fmt.Sprintf("plugins:\n  - type: udp_server\n    args:\n      listen: 127.0.0.1:%d\n", port)
				if err = a.writeTextFileDirect("configs/mosdns/config.yaml", cfg); err != nil {
					t.Fatal(err)
				}
				installTestMosDNSBinary(t, a, "sleep 0.45\necho dns-startup-error >&2\nexit 42\n")
			} else {
				if err = a.writeTextFileDirect(mihomoActiveConfigRelPath, fmt.Sprintf("mixed-port: %d\n", port)); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "slow":
					t.Setenv("MSF_TEST_STARTUP_ADDR", ln.Addr().String())
					ln.Close()
					exe, err := os.Executable()
					if err != nil {
						t.Fatal(err)
					}
					t.Setenv("MSF_TEST_CHILD", exe)
					installTestMihomoBinary(t, a, "exec \"$MSF_TEST_CHILD\" -test.run '^TestStartupChild$'\n")
				case "foreign":
					installTestMihomoBinary(t, a, "exec sleep 15\n")
				case "exit":
					installTestMihomoBinary(t, a, "sleep 0.45\necho proxy-startup-error\nexit 42\n")
				}
			}
			st, err := a.Services.Start(t.Context(), name)
			if mode == "slow" {
				if err != nil || !st.Running {
					t.Fatalf("delayed listener failed: %+v %v", st, err)
				}
				conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
				if err != nil {
					t.Fatal("returned before listener opened", err)
				}
				conn.Close()
				return
			}
			if err == nil || st.Running {
				t.Fatalf("accepted unready process: %v %v", st.Running, err)
			}
			if mode != "foreign" && !strings.Contains(err.Error(), "startup-error") {
				t.Fatalf("missing child diagnostic: %v", err)
			}
			if a.setting(serviceDesiredKey(name), "") == "true" {
				t.Fatal("enabled a failed start")
			}
			if _, err := os.Stat(filepath.Join(a.DataDir, "data", name+".pid")); !os.IsNotExist(err) {
				t.Fatalf("stale PID after error: %v", err)
			}
		})
	}
}

func TestDNSReadinessRequiresBothConfiguredTransports(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 not available: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	path := filepath.Join(t.TempDir(), "config.yaml")
	config := fmt.Sprintf("plugins:\n  - type: tcp_server\n    args: {listen: \"[::1]:%[1]d\"}\n  - type: udp_server\n    args: {listen: \"[::1]:%[1]d\"}\n", port)
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbe("mosdns", path)
	if probe == nil || probe.ready(os.Getpid()) {
		t.Fatal("TCP alone satisfied a dual transport configuration")
	}
	packet, err := net.ListenPacket("udp6", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if !probe.ready(os.Getpid()) {
		t.Fatal("did not recognize owned IPv6 TCP and UDP sockets")
	}
}

func TestLinuxPendingStartIsNotRunning(t *testing.T) {
	a := newTestApp(t)
	defer a.Services.Shutdown(context.Background())
	installTestMihomoBinary(t, a, "exec sleep 15\n")
	entered, release := make(chan struct{}), make(chan struct{})
	a.Services.startupProbe = func(string, string) *startupProbe {
		return &startupProbe{target: "fixture", ready: func(int) bool { close(entered); <-release; return true }}
	}
	result := make(chan error, 1)
	go func() { _, err := a.Services.Start(t.Context(), "mihomo"); result <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("probe did not start")
	}
	st := a.Services.Status("mihomo")
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if st.Status != "starting" || st.Running || st.PID <= 0 {
		t.Fatalf("pending launch reported %+v", st)
	}
}

func TestTunStartupDoesNotAcceptTransientLink(t *testing.T) {
	checks := 0
	// The first link observation can precede Mihomo's forwarding loop.
	// A disappearing link and early child exit must defeat that observation.
	done := make(chan struct{})
	probe := configuredStartupProbeForTunTest(t)
	probe.ready = func(int) bool {
		checks++
		if checks == 2 {
			close(done)
			return false
		}
		return true
	}
	ready, err := waitForStartup(done, nil, 1, probe)
	if ready || err != nil || checks < 2 {
		t.Fatalf("transient link accepted: ready=%t err=%v checks=%d", ready, err, checks)
	}
}

func configuredStartupProbeForTunTest(t *testing.T) *startupProbe {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("tun:\n  enable: true\n  device: mihomo\n"), 0600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbe("mihomo", p)
	if probe == nil {
		t.Fatal("missing TUN check")
	}
	return probe
}
