package server

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func formatProcIPv4Hex(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		panic("invalid ipv4: " + ipStr)
	}
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip))
}

func formatProcIPv6Hex(ipStr string) string {
	ip := net.ParseIP(ipStr).To16()
	if ip == nil {
		panic("invalid ipv6: " + ipStr)
	}
	var b strings.Builder
	for i := 0; i < 16; i += 4 {
		fmt.Fprintf(&b, "%08X", binary.NativeEndian.Uint32(ip[i:i+4]))
	}
	return b.String()
}

func setupSyntheticProc(t *testing.T, pid int, fdInodes map[string]string, tables map[string]string, fdinfo map[string]string, netDev string) {
	t.Helper()
	oldRoot := processProcRoot
	root := t.TempDir()
	processProcRoot = root
	t.Cleanup(func() { processProcRoot = oldRoot })

	pidDir := filepath.Join(root, strconv.Itoa(pid))
	for _, sub := range []string{"fd", "fdinfo", "net"} {
		if err := os.MkdirAll(filepath.Join(pidDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for fd, inode := range fdInodes {
		// On macOS/Linux, a symlink works even when its target doesn't exist.
		if err := os.Symlink("socket:["+inode+"]", filepath.Join(pidDir, "fd", fd)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range tables {
		if err := os.WriteFile(filepath.Join(pidDir, "net", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for fd, body := range fdinfo {
		if err := os.WriteFile(filepath.Join(pidDir, "fdinfo", fd), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if netDev != "" {
		if err := os.WriteFile(filepath.Join(pidDir, "net", "dev"), []byte(netDev), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func procSocketRow(localHex string, port int, state, inode string) string {
	return fmt.Sprintf("  0: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000 0 0 %s\n", localHex, port, state, inode)
}

func TestSocketProbeRejectsLoopbackWhenWildcardOrLANRequired(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("plugins:\n  - type: udp_server\n    args:\n      listen: \"0.0.0.0:5353\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbeForOS("mosdns", cfgPath, "linux")
	if probe == nil {
		t.Fatal("expected mosdns probe")
	}

	// Only loopback bound by PID 4242 — must NOT satisfy 0.0.0.0:5353.
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9001"},
		map[string]string{"udp": "sl  local_address rem_address st\n" + procSocketRow(formatProcIPv4Hex("127.0.0.1"), 5353, "07", "9001")},
		nil, "",
	)
	if probe.ready(4242) {
		t.Fatal("loopback socket satisfied 0.0.0.0:5353")
	}

	// Wildcard IPv4 bound by PID 4242 — must pass.
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9002"},
		map[string]string{"udp": "sl  local_address rem_address st\n" + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 5353, "07", "9002")},
		nil, "",
	)
	if !probe.ready(4242) {
		t.Fatal("0.0.0.0 socket failed to satisfy 0.0.0.0:5353")
	}

	// Explicit LAN bind address rejects loopback and accepts matching IP or wildcard IPv6.
	lanCfg := filepath.Join(dir, "lan.yaml")
	if err := os.WriteFile(lanCfg, []byte("plugins:\n  - type: tcp_server\n    args:\n      listen: \"192.168.10.2:5353\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lanProbe := configuredStartupProbeForOS("mosdns", lanCfg, "linux")
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9003"},
		map[string]string{"tcp": "sl  local_address rem_address st\n" + procSocketRow(formatProcIPv4Hex("127.0.0.1"), 5353, "0A", "9003")},
		nil, "",
	)
	if lanProbe.ready(4242) {
		t.Fatal("loopback socket satisfied explicit LAN address 192.168.10.2:5353")
	}
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9004"},
		map[string]string{"tcp6": "sl  local_address rem_address st\n" + procSocketRow(formatProcIPv6Hex("::ffff:192.168.10.2"), 5353, "0A", "9004")},
		nil, "",
	)
	if !lanProbe.ready(4242) {
		t.Fatal("IPv4-mapped IPv6 LAN socket failed to satisfy 192.168.10.2:5353")
	}
}

func TestMosDNSProbeFollowsIncludedSubConfigs(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "sub_config")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainCfg := filepath.Join(dir, "config.yaml")
	subCfg := filepath.Join(subDir, "server.yaml")
	// Include cycle back to config.yaml must not loop infinitely.
	if err := os.WriteFile(mainCfg, []byte("include:\n  - sub_config/server.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subCfg, []byte("include:\n  - ../config.yaml\nplugins:\n  - type: udp_server\n    args: {listen: \"127.0.0.1:5354\"}\n  - type: tcp_server\n    args: {listen: \"127.0.0.1:5354\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbeForOS("mosdns", mainCfg, "linux")
	if probe == nil {
		t.Fatal("expected probe from included MosDNS sub_config")
	}
	if !strings.Contains(probe.target, "tcp/5354") || !strings.Contains(probe.target, "udp/5354") {
		t.Fatalf("unexpected target: %s", probe.target)
	}
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9101", "4": "9102"},
		map[string]string{
			"tcp": "sl\n" + procSocketRow(formatProcIPv4Hex("127.0.0.1"), 5354, "0A", "9101"),
			"udp": "sl\n" + procSocketRow(formatProcIPv4Hex("127.0.0.1"), 5354, "07", "9102"),
		},
		nil, "",
	)
	if !probe.ready(4242) {
		t.Fatal("expected included TCP+UDP probe to succeed")
	}
}

func TestMihomoProbeJointlyChecksRedirAndTProxyAndRejectsLoopback(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("redir-port: 7892\ntproxy-port: 7893\nudp: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbeForOS("mihomo", cfgPath, "linux")
	if probe == nil {
		t.Fatal("expected joint redir+tproxy probe")
	}
	// Missing UDP tproxy must fail.
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9201", "4": "9202"},
		map[string]string{
			"tcp": "sl\n" + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7892, "0A", "9201") + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7893, "0A", "9202"),
		},
		nil, "",
	)
	if probe.ready(4242) {
		t.Fatal("expected failure when tproxy UDP socket is missing")
	}
	// Loopback redir must fail.
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9201", "4": "9202", "5": "9203"},
		map[string]string{
			"tcp": "sl\n" + procSocketRow(formatProcIPv4Hex("127.0.0.1"), 7892, "0A", "9201") + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7893, "0A", "9202"),
			"udp": "sl\n" + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7893, "07", "9203"),
		},
		nil, "",
	)
	if probe.ready(4242) {
		t.Fatal("expected failure when redir-port is bound only on loopback")
	}
	// All three non-loopback sockets must succeed.
	setupSyntheticProc(t, 4242,
		map[string]string{"3": "9201", "4": "9202", "5": "9203"},
		map[string]string{
			"tcp": "sl\n" + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7892, "0A", "9201") + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7893, "0A", "9202"),
			"udp": "sl\n" + procSocketRow(formatProcIPv4Hex("0.0.0.0"), 7893, "07", "9203"),
		},
		nil, "",
	)
	if !probe.ready(4242) {
		t.Fatal("expected success when redir TCP, tproxy TCP, and tproxy UDP are all bound")
	}
}

func TestTunProbeDefaultsBudgetAndDecouplesStabilityGrace(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("tun:\n  enable: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbeForOS("mihomo", cfgPath, "linux")
	if probe == nil {
		t.Fatal("expected TUN probe")
	}
	if probe.target != "TUN" {
		t.Fatalf("expected trimmed target 'TUN', got %q", probe.target)
	}
	if probe.timeout != 10*time.Second {
		t.Fatalf("expected 10s TUN acquire timeout, got %s", probe.timeout)
	}
	if probe.stableFor != 1200*time.Millisecond {
		t.Fatalf("expected 1200ms TUN stability window, got %s", probe.stableFor)
	}

	// Acquire happens right before timeout expires; grace period lets stability finish.
	done := make(chan struct{})
	cancel := make(chan struct{})
	start := time.Now()
	shortProbe := &startupProbe{
		target:    "TUN",
		timeout:   200 * time.Millisecond,
		stableFor: 250 * time.Millisecond,
		ready: func(int) bool {
			return time.Since(start) >= 420*time.Millisecond // after initial 300ms + 120ms (< 200ms acquire timeout)
		},
	}
	ready, err := waitForStartup(done, cancel, 1, shortProbe)
	if !ready || err != nil {
		t.Fatalf("expected stability grace to allow slow-acquired link, got ready=%v err=%v", ready, err)
	}
}

func TestTunProbeDiagnosesCrossNetnsAndProcPermission(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("tun:\n  enable: true\n  device: msf-nonexistent-tun9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := configuredStartupProbeForOS("mihomo", cfgPath, "linux")
	if probe == nil || probe.diagnose == nil {
		t.Fatal("expected TUN probe with diagnose hook")
	}
	setupSyntheticProc(t, 4242, nil, nil,
		map[string]string{"10": "iff:\tmsf-nonexistent-tun9\n"},
		"Inter-|\n face | bytes\nmsf-nonexistent-tun9: 0 0 0 0 0 0 0 0\n",
	)
	msg := probe.diagnose(4242)
	if !strings.Contains(strings.ToLower(msg), "netns") && !strings.Contains(strings.ToLower(msg), "namespace") {
		t.Fatalf("expected cross-netns diagnostic, got %q", msg)
	}
}
