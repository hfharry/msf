package server

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// A process surviving the observation window does not imply that its
// configured ingress is available. Never send traffic to a transparent proxy.
type startupProbe struct {
	target    string
	stableFor time.Duration
	timeout   time.Duration
	ready     func(int) bool
	diagnose  func(int) string
}

type socketRequirement struct {
	proto              string
	port               int
	expectedHost       string
	requireNonLoopback bool
	anyAddr            bool
}

func (r socketRequirement) label() string {
	return fmt.Sprintf("%s/%d", r.proto, r.port)
}

func configuredStartupProbe(name, config string) *startupProbe {
	return configuredStartupProbeForOS(name, config, runtime.GOOS)
}

func configuredStartupProbeForOS(name, config, targetOS string) *startupProbe {
	if targetOS != "linux" {
		return nil
	}
	if normalizeServiceName(name) == "singbox" || strings.HasSuffix(strings.ToLower(config), ".json") {
		return buildSingBoxStartupProbe(config)
	}
	cfg, err := readYAMLMap(config)
	if err != nil {
		return nil
	}
	if name == "mosdns" {
		return buildMosDNSStartupProbe(config)
	}
	if tun, ok := cfg["tun"].(map[string]any); ok && boolMapValue(tun, "enable", false) {
		device, _ := tun["device"].(string)
		device = strings.TrimSpace(device)
		target := "TUN"
		if device != "" {
			target = "TUN " + device
		}
		// The kernel can report UP about a second before Mihomo starts
		// forwarding on a fresh adapter. Keep acquisition and stability
		// budgets separate so slow TUN creation does not eat the stability window.
		return &startupProbe{
			target:    target,
			stableFor: 1200 * time.Millisecond,
			timeout:   10 * time.Second,
			ready:     func(pid int) bool { return ownsActiveTun(pid, device) },
			diagnose:  func(pid int) string { return diagnoseTunFailure(pid, device) },
		}
	}
	// Jointly require configured transparent proxy listeners and reject
	// loopback-only sockets masquerading as LAN/transparent ingress.
	var transparent []socketRequirement
	bindAddr, _ := cfg["bind-address"].(string)
	bindAddr = strings.TrimSpace(bindAddr)
	if port := intMapValue(cfg, "redir-port", 0); port > 0 && port <= 65535 {
		transparent = append(transparent, socketRequirement{
			proto:              "tcp",
			port:               port,
			expectedHost:       bindAddr,
			requireNonLoopback: true,
		})
	}
	if port := intMapValue(cfg, "tproxy-port", 0); port > 0 && port <= 65535 {
		transparent = append(transparent, socketRequirement{
			proto:              "tcp",
			port:               port,
			expectedHost:       bindAddr,
			requireNonLoopback: true,
		})
		if boolMapValue(cfg, "udp", false) {
			transparent = append(transparent, socketRequirement{
				proto:              "udp",
				port:               port,
				expectedHost:       bindAddr,
				requireNonLoopback: true,
			})
		}
	}
	if len(transparent) > 0 {
		return combineSocketProbes(transparent)
	}
	allowLAN := boolMapValue(cfg, "allow-lan", false)
	for _, key := range []string{"mixed-port", "port", "socks-port"} {
		if port := intMapValue(cfg, key, 0); port > 0 && port <= 65535 {
			req := socketRequirement{
				proto:        "tcp",
				port:         port,
				expectedHost: bindAddr,
				anyAddr:      !allowLAN && bindAddr == "",
			}
			return combineSocketProbes([]socketRequirement{req})
		}
	}
	return nil
}

func buildSingBoxStartupProbe(configPath string) *startupProbe {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var cfg struct {
		Inbounds []struct {
			Type          string `json:"type"`
			InterfaceName string `json:"interface_name"`
			Listen        string `json:"listen"`
			ListenPort    int    `json:"listen_port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil
	}
	var transparent []socketRequirement
	var localFallback []socketRequirement
	for _, ib := range cfg.Inbounds {
		typ := strings.ToLower(strings.TrimSpace(ib.Type))
		switch typ {
		case "tun":
			device := strings.TrimSpace(ib.InterfaceName)
			if device == "" {
				device = "singbox"
			}
			return &startupProbe{
				target:    "TUN " + device,
				stableFor: 1200 * time.Millisecond,
				timeout:   10 * time.Second,
				ready:     func(pid int) bool { return ownsActiveTun(pid, device) },
				diagnose:  func(pid int) string { return diagnoseTunFailure(pid, device) },
			}
		case "redirect":
			if ib.ListenPort > 0 && ib.ListenPort <= 65535 {
				transparent = append(transparent, socketRequirement{
					proto:              "tcp",
					port:               ib.ListenPort,
					expectedHost:       strings.TrimSpace(ib.Listen),
					requireNonLoopback: true,
				})
			}
		case "tproxy":
			if ib.ListenPort > 0 && ib.ListenPort <= 65535 {
				host := strings.TrimSpace(ib.Listen)
				transparent = append(transparent,
					socketRequirement{
						proto:              "tcp",
						port:               ib.ListenPort,
						expectedHost:       host,
						requireNonLoopback: true,
					},
					socketRequirement{
						proto:              "udp",
						port:               ib.ListenPort,
						expectedHost:       host,
						requireNonLoopback: true,
					},
				)
			}
		case "mixed", "http", "socks":
			if ib.ListenPort > 0 && ib.ListenPort <= 65535 {
				localFallback = append(localFallback, socketRequirement{
					proto:        "tcp",
					port:         ib.ListenPort,
					expectedHost: strings.TrimSpace(ib.Listen),
					anyAddr:      strings.TrimSpace(ib.Listen) == "",
				})
			}
		}
	}
	if len(transparent) > 0 {
		return combineSocketProbes(transparent)
	}
	if len(localFallback) > 0 {
		return combineSocketProbes([]socketRequirement{localFallback[0]})
	}
	return nil
}

func readYAMLMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

type mosdnsServerEntry struct {
	proto string
	host  string
	port  int
}

func buildMosDNSStartupProbe(configPath string) *startupProbe {
	entries := make([]mosdnsServerEntry, 0)
	visited := map[string]bool{}
	collectMosDNSServers(configPath, visited, &entries)
	if len(entries) == 0 {
		return nil
	}
	// Prefer the public DNS ingress (53) over auxiliary servers.
	primary := 0
	for _, entry := range entries {
		if primary == 0 || (entry.port == 53 && primary != 53) {
			primary = entry.port
		}
	}
	seen := map[string]bool{}
	reqs := make([]socketRequirement, 0)
	// Order TCP before UDP for deterministic target descriptions.
	for _, proto := range []string{"tcp", "udp"} {
		for _, entry := range entries {
			if entry.port != primary || entry.proto != proto {
				continue
			}
			key := proto + "|" + entry.host
			if seen[key] {
				continue
			}
			seen[key] = true
			reqs = append(reqs, socketRequirement{
				proto:        proto,
				port:         primary,
				expectedHost: entry.host,
			})
		}
	}
	if len(reqs) == 0 {
		return nil
	}
	return combineSocketProbes(reqs)
}

func collectMosDNSServers(configPath string, visited map[string]bool, out *[]mosdnsServerEntry) {
	abs := configPath
	if resolved, err := filepath.Abs(configPath); err == nil {
		abs = resolved
	} else {
		abs = filepath.Clean(configPath)
	}
	if visited[abs] {
		return
	}
	visited[abs] = true
	cfg, err := readYAMLMap(abs)
	if err != nil {
		return
	}
	plugins, _ := cfg["plugins"].([]any)
	for _, raw := range plugins {
		p, _ := raw.(map[string]any)
		typ, _ := p["type"].(string)
		if typ != "udp_server" && typ != "tcp_server" {
			continue
		}
		args, _ := p["args"].(map[string]any)
		listen, _ := args["listen"].(string)
		host, port := parseListenHostPort(listen)
		if port <= 0 || port > 65535 {
			continue
		}
		proto := "tcp"
		if typ == "udp_server" {
			proto = "udp"
		}
		*out = append(*out, mosdnsServerEntry{proto: proto, host: host, port: port})
	}
	baseDir := filepath.Dir(abs)
	if includes, ok := cfg["include"].([]any); ok {
		for _, raw := range includes {
			inc, ok := raw.(string)
			if !ok {
				continue
			}
			inc = strings.TrimSpace(inc)
			if inc == "" {
				continue
			}
			if !filepath.IsAbs(inc) {
				inc = filepath.Join(baseDir, inc)
			}
			collectMosDNSServers(inc, visited, out)
		}
	}
}

func parseListenHostPort(listen string) (string, int) {
	trimmed := strings.TrimSpace(listen)
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		trimmed = trimmed[idx+3:]
	}
	if trimmed == "" {
		return "", 0
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err == nil {
		port, convErr := strconv.Atoi(strings.TrimSpace(portStr))
		if convErr != nil {
			return "", 0
		}
		return strings.Trim(strings.TrimSpace(host), "[]"), port
	}
	port := portFromListen(trimmed, 0)
	if port <= 0 || port > 65535 {
		return "", 0
	}
	return "", port
}

func combineSocketProbes(reqs []socketRequirement) *startupProbe {
	labels := make([]string, 0, len(reqs))
	seenLabel := map[string]bool{}
	probes := make([]*startupProbe, 0, len(reqs))
	for _, req := range reqs {
		lbl := req.label()
		if !seenLabel[lbl] {
			seenLabel[lbl] = true
			labels = append(labels, lbl)
		}
		probes = append(probes, socketStartupProbeWithRequirement(req))
	}
	return &startupProbe{
		target: strings.Join(labels, " and "),
		ready: func(pid int) bool {
			for _, p := range probes {
				if !p.ready(pid) {
					return false
				}
			}
			return true
		},
		diagnose: func(pid int) string {
			var notes []string
			seen := map[string]bool{}
			for _, p := range probes {
				if p.diagnose == nil {
					continue
				}
				if msg := p.diagnose(pid); msg != "" && !seen[msg] {
					seen[msg] = true
					notes = append(notes, msg)
				}
			}
			return strings.Join(notes, "; ")
		},
	}
}

func socketStartupProbe(proto string, port int) *startupProbe {
	return socketStartupProbeWithRequirement(socketRequirement{
		proto:   proto,
		port:    port,
		anyAddr: true,
	})
}

func socketStartupProbeWithRequirement(req socketRequirement) *startupProbe {
	return &startupProbe{
		target: req.label(),
		ready: func(pid int) bool {
			dir := filepath.Join(processProcRoot, strconv.Itoa(pid))
			fds, err := os.ReadDir(filepath.Join(dir, "fd"))
			if err != nil {
				return false
			}
			owned := make(map[string]bool)
			for _, fd := range fds {
				link, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
				if err == nil && strings.HasPrefix(link, "socket:[") {
					owned[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
				}
			}
			if len(owned) == 0 {
				return false
			}
			// /proc/PID/net describes the whole network namespace. Match socket
			// inodes too, otherwise a different service on the same port passes.
			state := "0A"
			if req.proto == "udp" {
				state = "07"
			}
			suffix := fmt.Sprintf(":%04X", req.port)
			for _, table := range []string{req.proto, req.proto + "6"} {
				data, err := os.ReadFile(filepath.Join(dir, "net", table))
				if err != nil {
					continue
				}
				for _, row := range strings.Split(string(data), "\n") {
					fields := strings.Fields(row)
					if len(fields) <= 9 || fields[3] != state || !owned[fields[9]] {
						continue
					}
					if !strings.HasSuffix(fields[1], suffix) {
						continue
					}
					colon := strings.LastIndex(fields[1], ":")
					if colon <= 0 {
						continue
					}
					actual := decodeProcHexIP(fields[1][:colon])
					if procAddrMatchesExpected(actual, req) {
						return true
					}
				}
			}
			return false
		},
		diagnose: func(pid int) string {
			return diagnoseSocketFailure(pid, req.proto)
		},
	}
}

func decodeProcHexIP(hexIP string) net.IP {
	switch len(hexIP) {
	case 8:
		v, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return nil
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return net.IP(b[:])
	case 32:
		var b [16]byte
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(hexIP[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return nil
			}
			binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
		}
		return net.IP(b[:])
	default:
		return nil
	}
}

func procAddrMatchesExpected(actual net.IP, req socketRequirement) bool {
	if actual == nil {
		return false
	}
	if ip4 := actual.To4(); ip4 != nil {
		actual = ip4
	}
	if req.requireNonLoopback {
		if actual.IsLoopback() {
			return false
		}
		host := strings.Trim(strings.TrimSpace(req.expectedHost), "[]")
		if host != "" && host != "*" {
			if exp := net.ParseIP(host); exp != nil && !exp.IsUnspecified() {
				if exp4 := exp.To4(); exp4 != nil {
					exp = exp4
				}
				return actual.IsUnspecified() || actual.Equal(exp)
			}
		}
		return true
	}
	if req.anyAddr {
		return true
	}
	host := strings.Trim(strings.TrimSpace(req.expectedHost), "[]")
	if host == "" || host == "*" || host == "0.0.0.0" || host == "::" {
		return actual.IsUnspecified() || !actual.IsLoopback()
	}
	exp := net.ParseIP(host)
	if exp == nil {
		return false
	}
	if exp4 := exp.To4(); exp4 != nil {
		exp = exp4
	}
	if exp.IsUnspecified() {
		return actual.IsUnspecified() || !actual.IsLoopback()
	}
	if exp.IsLoopback() {
		return actual.Equal(exp) || actual.IsUnspecified()
	}
	return actual.Equal(exp) || actual.IsUnspecified()
}

func diagnoseSocketFailure(pid int, proto string) string {
	dir := filepath.Join(processProcRoot, strconv.Itoa(pid))
	if _, err := os.ReadDir(filepath.Join(dir, "fd")); err != nil && os.IsPermission(err) {
		return fmt.Sprintf("cannot read /proc/%d/fd: permission denied", pid)
	}
	var permErrors []string
	for _, table := range []string{proto, proto + "6"} {
		if _, err := os.ReadFile(filepath.Join(dir, "net", table)); err != nil && os.IsPermission(err) {
			permErrors = append(permErrors, fmt.Sprintf("/proc/%d/net/%s", pid, table))
		}
	}
	if len(permErrors) > 0 {
		return fmt.Sprintf("cannot read %s: permission denied", strings.Join(permErrors, ", "))
	}
	return ""
}

func ownsActiveTun(pid int, device string) bool {
	for _, name := range processTunNames(pid, device) {
		iface, err := net.InterfaceByName(name)
		if err == nil && iface.Flags&net.FlagUp != 0 {
			return true
		}
	}
	return false
}

func processTunNames(pid int, device string) []string {
	dir := filepath.Join(processProcRoot, strconv.Itoa(pid), "fdinfo")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	seen := map[string]bool{}
	for _, fd := range fds {
		info, err := os.ReadFile(filepath.Join(dir, fd.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(info), "\n") {
			if !strings.HasPrefix(line, "iff:") {
				continue
			}
			name := strings.TrimSpace(strings.TrimPrefix(line, "iff:"))
			if name == "" || (device != "" && device != name) || seen[name] {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func diagnoseTunFailure(pid int, device string) string {
	dir := filepath.Join(processProcRoot, strconv.Itoa(pid), "fdinfo")
	if _, err := os.ReadDir(dir); err != nil && os.IsPermission(err) {
		return fmt.Sprintf("cannot read /proc/%d/fdinfo: permission denied", pid)
	}
	names := processTunNames(pid, device)
	if len(names) == 0 {
		return ""
	}
	devData, err := os.ReadFile(filepath.Join(processProcRoot, strconv.Itoa(pid), "net", "dev"))
	if err != nil {
		if os.IsPermission(err) {
			return fmt.Sprintf("cannot read /proc/%d/net/dev: permission denied", pid)
		}
		return ""
	}
	devText := string(devData)
	for _, name := range names {
		if _, ifErr := net.InterfaceByName(name); ifErr != nil && strings.Contains(devText, name+":") {
			return fmt.Sprintf("TUN interface %s exists in child process network namespace (netns) but is not visible in host namespace", name)
		}
	}
	return ""
}

// Preserve the existing minimum observation window and allow slow initialisation
// when the configuration provides a verifiable target. Cancellation aborts
// waiting immediately so Stop/Shutdown never stall behind a pending launch.
func waitForStartup(done <-chan struct{}, cancel <-chan struct{}, pid int, probe *startupProbe) (bool, error) {
	first := time.NewTimer(300 * time.Millisecond)
	defer first.Stop()
	select {
	case <-done:
		return false, nil
	case <-cancel:
		return false, errors.New("startup cancelled")
	case <-first.C:
	}
	if probe != nil {
		timeout := 10 * time.Second
		if probe.timeout > 0 {
			timeout = probe.timeout
		}
		deadline := time.NewTimer(timeout)
		defer deadline.Stop()
		poll := time.NewTicker(100 * time.Millisecond)
		defer poll.Stop()
		var since time.Time
		graceUsed := false
	probeLoop:
		for {
			if !probe.ready(pid) {
				since = time.Time{}
			} else {
				if since.IsZero() {
					since = time.Now()
				}
				if time.Since(since) >= probe.stableFor {
					break probeLoop
				}
			}
			select {
			case <-done:
				return false, nil
			case <-cancel:
				return false, errors.New("startup cancelled")
			case <-deadline.C:
				if !probe.ready(pid) {
					since = time.Time{}
				} else {
					if since.IsZero() {
						since = time.Now()
					}
					if time.Since(since) >= probe.stableFor {
						break probeLoop
					}
				}
				if probe.stableFor > 0 && !since.IsZero() && !graceUsed {
					// Do not abort a link that was acquired just before timeout
					// while it is still completing its stability window.
					graceUsed = true
					remaining := probe.stableFor - time.Since(since)
					if remaining <= 0 {
						break probeLoop
					}
					deadline.Reset(remaining + 50*time.Millisecond)
					continue
				}
				if probe.diagnose != nil {
					if diag := probe.diagnose(pid); diag != "" {
						return false, fmt.Errorf("startup timed out waiting for %s (%s)", probe.target, diag)
					}
				}
				return false, fmt.Errorf("startup timed out waiting for %s", probe.target)
			case <-poll.C:
			}
		}
	}
	select {
	case <-done:
		return false, nil
	case <-cancel:
		return false, errors.New("startup cancelled")
	default:
		return true, nil
	}
}
