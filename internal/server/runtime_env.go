package server

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"
)

const dockerUpdateDisabledReason = "Docker containers should be updated by pulling a new image"
const fnOSUpdateDisabledReason = "fnOS FPK installs should be updated from fnOS / 飞牛应用中心 or the FPK package manager"

func IsDockerRuntime() bool {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MSF_RUNTIME")))
	if mode == "docker" || mode == "container" {
		return true
	}
	if mode != "" {
		return false
	}
	if fileExists("/.dockerenv") {
		return true
	}
	for _, path := range []string{"/proc/1/cgroup", "/proc/self/cgroup"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := strings.ToLower(string(b))
		if strings.Contains(text, "docker") || strings.Contains(text, "containerd") || strings.Contains(text, "kubepods") || strings.Contains(text, "podman") {
			return true
		}
	}
	return false
}

func IsMacOSRuntime() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MSF_RUNTIME"))) {
	case "macos", "darwin", "macos-daemon":
		return true
	default:
		return false
	}
}

func DockerCleanupNetworkOnExit() bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv("MSF_DOCKER_CLEANUP_NETWORK_ON_EXIT")))
	return value == "" || value == "1" || value == "true" || value == "yes" || value == "on"
}

func DockerNetworkMode() string {
	value := strings.ToLower(strings.TrimSpace(os.Getenv("MSF_DOCKER_NETWORK_MODE")))
	switch value {
	case "macvlan", "macvlan-tun":
		return "macvlan-tun"
	case "host", "host-tun", "":
		return "host-tun"
	default:
		return value
	}
}

func DockerUpdateDisabledReason() string {
	return dockerUpdateDisabledReason
}

func IsFnOSFPKRuntime() bool {
	for _, key := range []string{"MSF_RUNTIME", "MSF_PACKAGE_RUNTIME", "MSF_PACKAGE_TYPE", "FNOS_RUNTIME", "FNOS_PACKAGE_TYPE"} {
		value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if value == "fnos" || value == "fpk" || value == "fnos-fpk" || strings.Contains(value, "fnos") || strings.Contains(value, "fpk") {
			return true
		}
	}
	for _, path := range []string{"/etc/fnos-release", "/etc/feiniu-release", "/etc/fnOS-release", "/usr/local/fnos", "/var/packages/msf"} {
		if fileExists(path) {
			return true
		}
	}
	return false
}

func FnOSUpdateDisabledReason() string {
	return fnOSUpdateDisabledReason
}

func (a *App) ShutdownRuntime(ctx context.Context) error {
	a.networkRuntimeMu.Lock()
	defer a.networkRuntimeMu.Unlock()
	var errs []error
	cfg, _ := a.latestSetupConfig()
	cfg.defaults()
	// Clear msf-owned nft/policy routes before stopping child proxies so LAN
	// flows fall back to direct instead of blackholing, while honoring the
	// Docker opt-out guard inside defaultRestorePlatformNetwork.
	if err := restorePlatformNetwork(ctx, a, cfg); err != nil {
		errs = append(errs, err)
	}
	if err := a.Services.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// CleanupManagedLinuxNetwork removes only msf-owned nftables table and exact
// managed policy route priorities/local routes (used by systemd ExecStopPost
// and uninstall fallback so third-party table 100 rules are never touched).
func CleanupManagedLinuxNetwork(ctx context.Context) error {
	return CleanupManagedLinuxNetworkWithDataDir(ctx, "")
}

// CleanupManagedLinuxNetworkWithDataDir cleans msf-owned nftables/policy routes
// and, when dataDir is provided, also idempotently restores host /etc/resolv.conf
// and Linux gateway sysctls from MSF's persisted backups.
func CleanupManagedLinuxNetworkWithDataDir(ctx context.Context, dataDir string) error {
	if IsDockerRuntime() && !DockerCleanupNetworkOnExit() {
		return nil
	}
	return cleanupManagedLinuxNetworkWithDataDirAndRunner(ctx, dataDir, combinedOutputWithTimeout)
}

func cleanupManagedLinuxNetworkWithRunner(
	ctx context.Context,
	run func(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error),
) error {
	return cleanupManagedLinuxNetworkWithDataDirAndRunner(ctx, "", run)
}

func cleanupManagedLinuxNetworkWithDataDirAndRunner(
	ctx context.Context,
	dataDir string,
	run func(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error),
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var errs []error
	_, _ = run(ctx, 5*time.Second, "nft", "delete", "table", "inet", "msf")
	for _, family := range []struct {
		showArgs []string
		delBase  []string
		routeDel []string
	}{
		{
			showArgs: []string{"-N", "rule", "show"},
			delBase:  []string{"rule", "del", "pref"},
			routeDel: []string{"route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "100"},
		},
		{
			showArgs: []string{"-6", "-N", "rule", "show"},
			delBase:  []string{"-6", "rule", "del", "pref"},
			routeDel: []string{"-6", "route", "del", "local", "::/0", "dev", "lo", "table", "100"},
		},
	} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if out, err := run(ctx, 3*time.Second, "ip", family.showArgs...); err == nil {
			for _, prio := range managedPriorities(string(out)) {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				args := append(append([]string{}, family.delBase...), prio)
				_, _ = run(ctx, 5*time.Second, "ip", args...)
			}
		}
		_, _ = run(ctx, 5*time.Second, "ip", family.routeDel...)
	}
	if strings.TrimSpace(dataDir) != "" {
		if err := restoreLinuxSystemDNSAtPath(dataDir, linuxResolvConfPath, SetupConfig{}); err != nil {
			errs = append(errs, err)
		}
		if err := restoreLinuxGatewaySysctls(dataDir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *App) shouldCleanupDockerNetwork() bool {
	if desired := a.setting(nftDesiredKey, ""); desired != "" {
		return desired == "true"
	}
	if cfg, ok := a.latestSetupConfig(); ok {
		cfg.defaults()
		return shouldRestoreNFT(cfg)
	}
	return false
}
