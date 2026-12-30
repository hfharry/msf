package server

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// MSF_TEST_NFT=1 go test -count=1 -run '^TestNFTAtomicReload$' ./internal/server
// Requires root, nft and ip. Never install rules in the caller's network namespace.
func TestNFTAtomicReload(t *testing.T) {
	if os.Getenv("MSF_TEST_NFT") != "1" {
		t.Skip("opt in on a disposable Linux runner with nft and ip")
	}
	if os.Getenv("MSF_NFT_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestNFTAtomicReload$", "-test.v")
		cmd.Env = append(os.Environ(), "MSF_NFT_CHILD=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated nft reload: %v\n%s", err, out)
		}
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		t.Fatal("expected a fresh network namespace with only a down loopback device")
	}
	ctx := t.Context()
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}
	run("ip", "link", "set", "lo", "up")
	run("nft", "add", "table", "inet", "unrelated")
	a := newTestApp(t)
	path := filepath.Join(a.DataDir, "configs/network/network.nft")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	apply := func(content string, wantErr bool) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := a.applyNFT(ctx)
		if (err != nil) != wantErr {
			t.Fatalf("applyNFT error = %v, want error %v, output %s", err, wantErr, out)
		}
	}
	const first = "table inet msf { chain previous { }\n}\n"
	const second = "table inet msf { chain replacement { }\n}\n"
	apply(first, false)
	rules := run("ip", "rule", "list")
	routes := run("ip", "route", "list", "table", "100")
	if !strings.Contains(rules, "lookup 100") || !strings.Contains(routes, "dev lo") {
		t.Fatal("missing initial policy routing")
	}
	for _, rejected := range []string{
		"table inet msf { invalid syntax here }\n",
		second + "add rule inet msf replacement jump missing_chain\n",
		"#!/usr/sbin/nft -f\nflush ruleset\n# no replacement\n",
	} {
		apply(rejected, true)
		if got := run("ip", "rule", "list"); got != rules {
			t.Errorf("policy rules changed after rejection: %s", got)
		}
		if got := run("ip", "route", "list", "table", "100"); got != routes {
			t.Errorf("policy routes changed after rejection: %s", got)
		}
		run("nft", "list", "chain", "inet", "msf", "previous")
	}
	apply("flush ruleset\n"+second, false)
	apply(second, false)
	table := run("nft", "list", "table", "inet", "msf")
	if strings.Contains(table, "previous") || strings.Count(table, "chain replacement") != 1 {
		t.Fatalf("unexpected reloaded table: %s", table)
	}
	if got := run("ip", "rule", "list"); got != rules {
		t.Errorf("rules after repeated reload: %s", got)
	}
	run("nft", "list", "table", "inet", "unrelated")
}
