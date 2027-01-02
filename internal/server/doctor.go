package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type DoctorCheck struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Status   string `json:"status"` // ok, warn, fail, skip
	Summary  string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
}

type DoctorReport struct {
	Version     string        `json:"version"`
	BootID      string        `json:"boot_id,omitempty"`
	GitHubRepo  string        `json:"github_repo,omitempty"`
	Platform    string        `json:"platform"`
	DataDir     string        `json:"data_dir"`
	ServiceName string        `json:"service_name"`
	Initialized bool          `json:"initialized"`
	ProxyCore   string        `json:"proxy_core"`
	ProxyMode   string        `json:"proxy_mode"`
	WebPort     string        `json:"web_port"`
	EnableIPv6  bool          `json:"enable_ipv6"`
	Root        bool          `json:"root"`
	OK          bool          `json:"ok"`
	FailCount   int           `json:"fail_count"`
	WarnCount   int           `json:"warn_count"`
	Checks      []DoctorCheck `json:"checks"`
}

func (a *App) RunDoctorReport(ctx context.Context, serviceName string) DoctorReport {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = "msf"
	}
	cfg, initialized := a.latestSetupConfig()
	webPort := strings.TrimSpace(cfg.WebPort)
	if webPort == "" {
		if a.ListenPort > 0 {
			webPort = strconv.Itoa(a.ListenPort)
		} else {
			webPort = "7777"
		}
	}
	proxyMode := strings.ToLower(strings.TrimSpace(cfg.LinuxProxyMode))
	switch proxyMode {
	case "tun":
		proxyMode = "tun"
	default:
		proxyMode = "nftables"
	}

	activeCore := a.activeProxyCoreOrDefault()
	report := DoctorReport{
		Version:     a.Version,
		BootID:      a.BootID,
		GitHubRepo:  a.EffectiveGitHubRepo(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		DataDir:     a.DataDir,
		ServiceName: serviceName,
		Initialized: initialized,
		ProxyCore:   activeCore,
		ProxyMode:   proxyMode,
		WebPort:     webPort,
		EnableIPv6:  cfg.EnableIPv6,
		Root:        os.Geteuid() == 0,
	}

	addCheck := func(id, category, status, summary, detail string) {
		report.Checks = append(report.Checks, DoctorCheck{
			ID:       id,
			Category: category,
			Status:   status,
			Summary:  summary,
			Detail:   strings.TrimSpace(detail),
		})
	}

	// 1. Required data directories.
	for _, rel := range []string{"configs/mosdns", "configs/mihomo", "configs/singbox", "configs/network", "logs", "database", "data/binaries"} {
		full := filepath.Join(a.DataDir, rel)
		if info, err := os.Stat(full); err != nil {
			addCheck("dir."+strings.ReplaceAll(rel, "/", "_"), "storage", "fail", rel+" missing", err.Error())
		} else if !info.IsDir() {
			addCheck("dir."+strings.ReplaceAll(rel, "/", "_"), "storage", "fail", rel+" is not a directory", full)
		} else {
			addCheck("dir."+strings.ReplaceAll(rel, "/", "_"), "storage", "ok", rel+" ok", "")
		}
	}

	// 2. Managed child services (active core enforced; standby core never fails).
	svcByName := map[string]ServiceStatus{}
	for _, st := range a.Services.ListAll() {
		svcByName[st.Name] = st
		isStandby := (st.Name == "mihomo" || st.Name == "singbox") && st.Name != activeCore
		if isStandby {
			if st.Installed {
				addCheck("service."+st.Name+"_standby", "service", "ok", st.Name+" standby (installed)", fmt.Sprintf("binary=%s", st.BinaryPath))
			} else {
				addCheck("service."+st.Name+"_standby", "service", "warn", st.Name+" standby binary not preinstalled", fmt.Sprintf("binary=%s", st.BinaryPath))
			}
			continue
		}
		desired := a.setting(serviceDesiredKey(st.Name), "") == "true"
		detail := fmt.Sprintf("pid=%d binary=%s", st.PID, st.BinaryPath)
		switch {
		case st.Running:
			addCheck("service."+st.Name, "service", "ok", st.Name+" running", detail)
		case !st.Installed && desired:
			addCheck("service."+st.Name, "service", "fail", st.Name+" binary missing while desired", detail)
		case !st.Installed:
			addCheck("service."+st.Name, "service", "warn", st.Name+" not installed", detail)
		case desired && a.networkRuntimeDesired() == runtimeStateEnabled:
			addCheck("service."+st.Name, "service", "fail", st.Name+" stopped while runtime enabled", detail)
		default:
			addCheck("service."+st.Name, "service", "ok", st.Name+" stopped", detail)
		}
	}

	// 3. Systemd unit state (Linux).
	if runtime.GOOS == "linux" {
		unitFile := filepath.Join("/etc/systemd/system", serviceName+".service")
		if _, err := os.Stat(unitFile); err == nil {
			out, err := combinedOutputWithTimeout(ctx, 3*time.Second, "systemctl", "is-active", serviceName)
			state := strings.TrimSpace(string(out))
			if err == nil && state == "active" {
				addCheck("systemd.unit", "systemd", "ok", serviceName+" active", "")
			} else {
				addCheck("systemd.unit", "systemd", "warn", serviceName+" state="+state, "")
			}
		} else {
			addCheck("systemd.unit", "systemd", "skip", serviceName+" systemd unit not installed", "")
		}
	}

	// 4. Mode-aware TCP/UDP ports.
	checkTCP := func(id, label, port string, skip bool) {
		if skip {
			addCheck("port."+id, "port", "skip", fmt.Sprintf("%s :%s skipped in %s mode", label, port, proxyMode), "")
			return
		}
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			addCheck("port."+id, "port", "ok", fmt.Sprintf("%s tcp :%s listening", label, port), "")
			return
		}
		addCheck("port."+id, "port", "warn", fmt.Sprintf("%s tcp :%s not listening", label, port), err.Error())
	}
	checkTCP("web", "web", webPort, false)
	checkTCP("mihomo_controller", "mihomo-controller", "9090", false)
	checkTCP("mosdns_api", "mosdns-api", "9099", false)
	checkTCP("http", "http", "7890", false)
	checkTCP("socks", "socks", "7891", false)
	checkTCP("mixed", "mixed", "7892", false)
	checkTCP("redirect", "redirect", "7877", proxyMode == "tun")

	// UDP :53 & :7896 probes (mode-aware + conflict detection).
	dnsUDPListening, dnsUDPDetail := doctorProbeUDPListener(ctx, 53)
	if dnsUDPListening {
		if !svcByName["mosdns"].Running && strings.Contains(strings.ToLower(dnsUDPDetail), "systemd-resolve") {
			addCheck("port.dns", "port", "fail", "udp :53 occupied by systemd-resolved while mosdns stopped", dnsUDPDetail)
		} else {
			addCheck("port.dns", "port", "ok", "dns udp :53 listening", dnsUDPDetail)
		}
	} else if svcByName["mosdns"].Running {
		addCheck("port.dns", "port", "fail", "mosdns running but udp :53 not listening", dnsUDPDetail)
	} else {
		addCheck("port.dns", "port", "warn", "dns udp :53 not listening", dnsUDPDetail)
	}

	if proxyMode == "tun" {
		addCheck("port.tproxy", "port", "skip", "tproxy udp :7896 skipped in tun mode", "")
	} else {
		tpListening, tpDetail := doctorProbeUDPListener(ctx, 7896)
		if tpListening {
			addCheck("port.tproxy", "port", "ok", "tproxy udp :7896 listening", tpDetail)
		} else if svcByName[activeCore].Running {
			addCheck("port.tproxy", "port", "fail", activeCore+" running in nftables mode but udp :7896 not listening", tpDetail)
		} else {
			addCheck("port.tproxy", "port", "warn", "tproxy udp :7896 not listening", tpDetail)
		}
	}

	// 5. Linux kernel primitives, sysctl, TUN, and nftables/policy routing.
	if runtime.GOOS == "linux" {
		for _, bin := range []string{"nft", "ip", "ss"} {
			if _, err := exec.LookPath(bin); err == nil {
				addCheck("cmd."+bin, "system", "ok", bin+" available", "")
			} else if bin == "ss" {
				addCheck("cmd."+bin, "system", "warn", bin+" missing", "")
			} else {
				addCheck("cmd."+bin, "system", "fail", bin+" missing", "install nftables / iproute2")
			}
		}

		if proxyMode == "tun" {
			if _, err := os.Stat("/dev/net/tun"); err == nil {
				addCheck("kernel.tun", "kernel", "ok", "/dev/net/tun present", "")
			} else {
				addCheck("kernel.tun", "kernel", "fail", "/dev/net/tun missing", err.Error())
			}
		} else {
			addCheck("kernel.tun", "kernel", "skip", "/dev/net/tun not required in nftables mode", "")
		}

		if initialized {
			if v, err := readLinuxSysctl("net/ipv4/ip_forward"); err == nil && v == "1" {
				addCheck("sysctl.ip_forward", "kernel", "ok", "net.ipv4.ip_forward=1", "")
			} else if a.networkRuntimeDesired() == runtimeStateEnabled {
				addCheck("sysctl.ip_forward", "kernel", "fail", "net.ipv4.ip_forward="+v, "forwarding required for LAN gateway")
			} else {
				addCheck("sysctl.ip_forward", "kernel", "warn", "net.ipv4.ip_forward="+v, "")
			}

			if cfg.EnableIPv6 {
				v6Fwd, _ := readLinuxSysctl("net/ipv6/conf/all/forwarding")
				if v6Fwd == "1" {
					addCheck("sysctl.ipv6_forwarding", "kernel", "ok", "net.ipv6.conf.all.forwarding=1", "")
				} else if a.networkRuntimeDesired() == runtimeStateEnabled {
					addCheck("sysctl.ipv6_forwarding", "kernel", "fail", "net.ipv6.conf.all.forwarding="+v6Fwd, "IPv6 enabled but forwarding is off")
				} else {
					addCheck("sysctl.ipv6_forwarding", "kernel", "warn", "net.ipv6.conf.all.forwarding="+v6Fwd, "")
				}
			}

			if proxyMode != "tun" && a.networkRuntimeDesired() == runtimeStateEnabled {
				st := a.nftStatus()
				tableLoaded, _ := st["table_loaded"].(bool)
				ruleLoaded, _ := st["rule_loaded"].(bool)
				routeLoaded, _ := st["route_loaded"].(bool)
				if tableLoaded && ruleLoaded && routeLoaded {
					addCheck("kernel.nftables", "kernel", "ok", "table inet msf and table 100 policy routing active", "")
				} else {
					addCheck("kernel.nftables", "kernel", "fail", "nftables or table 100 policy routing incomplete",
						fmt.Sprintf("table=%t rule=%t route=%t", tableLoaded, ruleLoaded, routeLoaded))
				}
			}
		}
	}

	report.OK = true
	for _, chk := range report.Checks {
		switch chk.Status {
		case "fail":
			report.FailCount++
			report.OK = false
		case "warn":
			report.WarnCount++
		}
	}
	return report
}

func doctorProbeUDPListener(ctx context.Context, port int) (bool, string) {
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("ss"); err == nil {
			out, err := combinedOutputWithTimeout(ctx, 2*time.Second, "ss", "-H", "-lunp", fmt.Sprintf("sport = :%d", port))
			trimmed := strings.TrimSpace(string(out))
			if err == nil && trimmed != "" {
				return true, trimmed
			}
		}
	}
	ln, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return true, err.Error()
	}
	_ = ln.Close()
	return false, ""
}
