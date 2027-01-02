package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISwitchCoreAndLogs(t *testing.T) {
	if got := normalizeCLIService("sing-box"); got != "singbox" {
		t.Fatalf("normalizeCLIService(sing-box) = %q, want singbox", got)
	}
	if got := normalizeCLIService("singbox"); got != "singbox" {
		t.Fatalf("normalizeCLIService(singbox) = %q, want singbox", got)
	}
	paths := cliLogPaths("/tmp/msf-test", "singbox")
	if len(paths) == 0 || !strings.HasSuffix(paths[0], filepath.Join("logs", "singbox.out.log")) {
		t.Fatalf("unexpected singbox log paths: %v", paths)
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "data/binaries/singbox/sing-box")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"init", "-c", dir}); err != nil {
		t.Fatalf("init: %v", err)
	}
	// Invalid target must fail.
	if err := run([]string{"switch-core", "-c", dir, "invalid"}); err == nil {
		t.Fatal("expected invalid switch-core target to fail")
	}
}
