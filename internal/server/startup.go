package server

import (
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
	ready     func(int) bool
}

func configuredStartupProbe(name, config string) *startupProbe {
	if runtime.GOOS != "linux" {
		return nil
	}
	data, err := os.ReadFile(config)
	if err != nil {
		return nil
	}
	var cfg map[string]any
	if yaml.Unmarshal(data, &cfg) != nil {
		return nil
	}
	if name == "mosdns" {
		// Prefer the public DNS ingress over auxiliary servers. When TCP
		// and UDP share it, both must be bound by this process.
		plugins, _ := cfg["plugins"].([]any)
		primary := 0
		var tcp, udp bool
		for _, raw := range plugins {
			p, _ := raw.(map[string]any)
			typ, _ := p["type"].(string)
			if typ != "udp_server" && typ != "tcp_server" {
				continue
			}
			args, _ := p["args"].(map[string]any)
			listen, _ := args["listen"].(string)
			port := portFromListen(listen, 0)
			if port <= 0 || port > 65535 {
				continue
			}
			if primary == 0 || (port == 53 && primary != 53) {
				primary, tcp, udp = port, false, false
			}
			if port == primary {
				tcp = tcp || typ == "tcp_server"
				udp = udp || typ == "udp_server"
			}
		}
		switch {
		case tcp && udp:
			t, u := socketStartupProbe("tcp", primary), socketStartupProbe("udp", primary)
			return &startupProbe{target: t.target + " and " + u.target, ready: func(pid int) bool { return t.ready(pid) && u.ready(pid) }}
		case udp:
			return socketStartupProbe("udp", primary)
		case tcp:
			return socketStartupProbe("tcp", primary)
		}
		return nil
	}
	if tun, ok := cfg["tun"].(map[string]any); ok && boolMapValue(tun, "enable", false) {
		device, _ := tun["device"].(string)
		// The kernel can report UP about a second before Mihomo starts
		// forwarding on a fresh adapter. Require a continuous series of
		// successful ownership checks, including after a delayed exec.
		return &startupProbe{
			target:    "TUN " + device,
			stableFor: 1200 * time.Millisecond,
			ready:     func(pid int) bool { return ownsActiveTun(pid, device) },
		}
	}
	// Prefer a transparent ingress over optional local proxy endpoints.
	for _, key := range []string{"redir-port", "tproxy-port", "mixed-port", "port", "socks-port"} {
		if port := intMapValue(cfg, key, 0); port > 0 && port <= 65535 {
			return socketStartupProbe("tcp", port)
		}
	}
	return nil
}

func socketStartupProbe(proto string, port int) *startupProbe {
	return &startupProbe{target: fmt.Sprintf("%s/%d", proto, port), ready: func(pid int) bool {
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
		if proto == "udp" {
			state = "07"
		}
		suffix := fmt.Sprintf(":%04X", port)
		for _, table := range []string{proto, proto + "6"} {
			data, err := os.ReadFile(filepath.Join(dir, "net", table))
			if err != nil {
				continue
			}
			for _, row := range strings.Split(string(data), "\n") {
				fields := strings.Fields(row)
				if len(fields) > 9 && fields[3] == state && strings.HasSuffix(fields[1], suffix) && owned[fields[9]] {
					return true
				}
			}
		}
		return false
	}}
}

func ownsActiveTun(pid int, device string) bool {
	dir := filepath.Join(processProcRoot, strconv.Itoa(pid), "fdinfo")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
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
			if name == "" || (device != "" && device != name) {
				continue
			}
			iface, err := net.InterfaceByName(name)
			if err == nil && iface.Flags&net.FlagUp != 0 {
				return true
			}
		}
	}
	return false
}

// Preserve the existing minimum observation window and allow slow initialisation
// when the configuration provides a verifiable target. The child outlives the
// request, so a client disconnect must not tear down a healthy launch.
func waitForStartup(done <-chan struct{}, pid int, probe *startupProbe) (bool, error) {
	first := time.NewTimer(300 * time.Millisecond)
	defer first.Stop()
	select {
	case <-done:
		return false, nil
	case <-first.C:
	}
	if probe != nil {
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		poll := time.NewTicker(100 * time.Millisecond)
		defer poll.Stop()
		var since time.Time
		for {
			if !probe.ready(pid) {
				since = time.Time{}
			} else {
				if since.IsZero() {
					since = time.Now()
				}
				if time.Since(since) >= probe.stableFor {
					break
				}
			}
			select {
			case <-done:
				return false, nil
			case <-deadline.C:
				return false, fmt.Errorf("startup timed out waiting for %s", probe.target)
			case <-poll.C:
			}
		}
	}
	select {
	case <-done:
		return false, nil
	default:
		return true, nil
	}
}
