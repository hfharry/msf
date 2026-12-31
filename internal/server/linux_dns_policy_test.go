package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinuxSystemDNSTakeoverAndIdempotentRestore(t *testing.T) {
	t.Run("regular_file", func(t *testing.T) {
		app := newTestApp(t)
		etcDir := t.TempDir()
		resolvPath := filepath.Join(etcDir, "resolv.conf")
		orig := "search home.lan\noptions edns0\nnameserver 192.168.1.1\n"
		if err := os.WriteFile(resolvPath, []byte(orig), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := SetupConfig{AutoSetDNS: true, MosDNSEnabled: true, DNSOn: "127.0.0.1", DNSOff: "223.5.5.5"}
		if err := applyLinuxSystemDNSToPath(app.DataDir, resolvPath, cfg); err != nil {
			t.Fatalf("first applyLinuxSystemDNSToPath failed: %v", err)
		}
		got, err := os.ReadFile(resolvPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "nameserver 127.0.0.1") || !strings.Contains(string(got), "search home.lan") {
			t.Fatalf("resolv.conf missing expected nameserver/search:\n%s", string(got))
		}
		// Repeated apply must NOT clobber original backup with 127.0.0.1.
		if err := applyLinuxSystemDNSToPath(app.DataDir, resolvPath, cfg); err != nil {
			t.Fatalf("second applyLinuxSystemDNSToPath failed: %v", err)
		}
		if err := restoreLinuxSystemDNSAtPath(app.DataDir, resolvPath, cfg); err != nil {
			t.Fatalf("restoreLinuxSystemDNSAtPath failed: %v", err)
		}
		restored, err := os.ReadFile(resolvPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(restored) != orig {
			t.Fatalf("restored resolv.conf mismatch:\ngot:\n%s\nwant:\n%s", string(restored), orig)
		}
		if _, err := os.Stat(linuxResolvBackupPath(app.DataDir)); !os.IsNotExist(err) {
			t.Fatalf("backup file should be removed after restore, err=%v", err)
		}
	})

	t.Run("symlink", func(t *testing.T) {
		app := newTestApp(t)
		etcDir := t.TempDir()
		target := filepath.Join(etcDir, "stub-resolv.conf")
		if err := os.WriteFile(target, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resolvPath := filepath.Join(etcDir, "resolv.conf")
		if err := os.Symlink(target, resolvPath); err != nil {
			t.Fatal(err)
		}
		cfg := SetupConfig{AutoSetDNS: true, MosDNSEnabled: true, DNSOn: "127.0.0.1", DNSOff: "223.5.5.5"}
		if err := applyLinuxSystemDNSToPath(app.DataDir, resolvPath, cfg); err != nil {
			t.Fatal(err)
		}
		if err := restoreLinuxSystemDNSAtPath(app.DataDir, resolvPath, cfg); err != nil {
			t.Fatal(err)
		}
		linkTarget, err := os.Readlink(resolvPath)
		if err != nil || linkTarget != target {
			t.Fatalf("expected original symlink %q restored, got %q err=%v", target, linkTarget, err)
		}
	})
}

func TestPolicyRoutesSkipsIPv6WhenDisabledOnIPv4OnlyKernelAndIgnoresThirdPartyRules(t *testing.T) {
	// IPv4-only kernel returns Address family not supported on ip -6.
	runner := func(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		if strings.HasPrefix(joined, "ip -6 ") {
			return []byte("RTNETLINK answers: Address family not supported by protocol\n"), errors.New("exit status 2")
		}
		if strings.Contains(joined, "rule show") {
			return []byte("0:\tfrom all lookup local\n32760:\tfrom 10.0.0.0/8 fwmark 0x1/0xff lookup 100\n"), nil
		}
		return []byte(""), nil
	}
	var out bytes.Buffer
	plan, err := planPolicyRoutesWithRunner(context.Background(), &out, false, runner)
	if err != nil {
		t.Fatalf("planPolicyRoutes should skip unsupported IPv6 when enableIPv6=false, got: %v", err)
	}
	if len(plan) != 2 {
		t.Fatalf("expected IPv4 route+rule additions only, got %+v", plan)
	}

	// Residual checker must ignore third-party masked/source-scoped table 100 rules.
	residual := managedNetworkStateResidualWithRunner(context.Background(), func(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		switch joined {
		case "nft list table inet msf":
			return nil, errors.New("no such table")
		case "ip -N rule show":
			return []byte("32760:\tfrom 10.0.0.0/8 fwmark 0x1/0xff lookup 100\n"), nil
		case "ip -6 -N rule show":
			return []byte("RTNETLINK answers: Address family not supported by protocol\n"), errors.New("exit status 2")
		default:
			return []byte(""), nil
		}
	})
	if len(residual) != 0 {
		t.Fatalf("expected zero residual when only third-party rule exists, got %v", residual)
	}
}

func TestSetupInitializePersistsDomesticUpstreamsLinksNFTPolicyAndFiltersLinuxVirtualNICs(t *testing.T) {
	app := newTestApp(t)
	initBody := map[string]any{
		"username":           "admin",
		"password":           "password1234",
		"confirmPassword":    "password1234",
		"webPort":            "7777",
		"selected_interface": "eth0",
		"linux_proxy_mode":   "nft",
		"nft_proxy_policy":   "direct_default",
		"proxyCore":          "mihomo",
		"mosdnsEnabled":      true,
		"domestic_upstreams": []map[string]any{
			{"name": "阿里公共DNS", "protocol": "udp", "addr": "223.5.5.5:53"},
			{"name": "阿里DoH", "protocol": "doh", "addr": "https://223.5.5.5/dns-query"},
		},
	}
	res := requestJSON(t, app, http.MethodPost, "/api/v1/setup/initialize", "", initBody)
	if res.Code != http.StatusOK {
		t.Fatalf("initialize failed: status=%d body=%s", res.Code, res.Body.String())
	}

	forwardLocal, err := os.ReadFile(filepath.Join(app.DataDir, "configs/mosdns/sub_config/forward_local.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(forwardLocal)
	if !strings.Contains(text, "223.5.5.5:53") || !strings.Contains(text, "https://223.5.5.5/dns-query") {
		t.Fatalf("domestic_upstreams from initialize were not persisted to forward_local.yaml:\n%s", text)
	}

	switch2, err := os.ReadFile(filepath.Join(app.DataDir, "configs/mosdns/rule/switch2.txt"))
	if err != nil {
		t.Fatal(err)
	}
	switch12, err := os.ReadFile(filepath.Join(app.DataDir, "configs/mosdns/rule/switch12.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(switch2)) != "A" || strings.TrimSpace(string(switch12)) != "B" {
		t.Fatalf("direct_default nft_proxy_policy should enable MosDNS whitelist (switch2=A, switch12=B), got switch2=%q switch12=%q", string(switch2), string(switch12))
	}

	// Verify Linux virtual interface filter + default route preference.
	routeTable := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\ndocker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\nenp3s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	if got := parseLinuxDefaultRouteInterface(routeTable); got != "enp3s0" {
		t.Fatalf("parseLinuxDefaultRouteInterface = %q, want enp3s0", got)
	}
	for _, virt := range []string{"docker0", "br-1234", "veth99a", "virbr0", "tun0", "wg0", "tailscale0", "mihomo"} {
		if !isLinuxVirtualSetupInterface(virt) {
			t.Errorf("expected %q to be treated as virtual interface", virt)
		}
	}
	if isLinuxVirtualSetupInterface("enp3s0") || isLinuxVirtualSetupInterface("eth0") {
		t.Errorf("physical NIC misclassified as virtual")
	}
}
