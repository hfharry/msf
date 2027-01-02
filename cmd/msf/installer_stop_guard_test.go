package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallScriptAbortsWhenStopFailsOrNoStartActive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell installer test")
	}
	scriptPath := filepath.Join("..", "..", "packaging", "install.sh")
	scriptBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}

	runCase := func(t *testing.T, systemctlMock string, extraArgs ...string) (int, string, string, string) {
		t.Helper()
		root := t.TempDir()
		binDir := filepath.Join(root, "bin")
		pkgDir := filepath.Join(root, "pkg")
		unitDir := filepath.Join(root, "units")
		runDir := filepath.Join(root, "run")
		destPrefix := filepath.Join(root, "dest")
		dataDir := filepath.Join(root, "data")
		logFile := filepath.Join(root, "events.log")
		for _, d := range []string{binDir, pkgDir, unitDir, runDir, filepath.Join(destPrefix, "bin"), dataDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(pkgDir, "install.sh"), scriptBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		// Seed a pre-existing installed binary to confirm failed upgrades leave it untouched.
		origBin := filepath.Join(destPrefix, "bin", "msf")
		if err := os.WriteFile(origBin, []byte("#!/bin/sh\necho original-msf\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Candidate bundled binary logs invocations to $LOG.
		if err := os.WriteFile(filepath.Join(pkgDir, "msf"), []byte("#!/bin/sh\necho \"msf $*\" >> \"$LOG\"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Mock `id` so non-root host unit tests exercise the unmodified root check in install.sh.
		if err := os.WriteFile(filepath.Join(binDir, "id"), []byte("#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo 0; exit 0; fi\nexec /usr/bin/id \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctlMock), 0o755); err != nil {
			t.Fatal(err)
		}
		args := append([]string{filepath.Join(pkgDir, "install.sh"), "--prefix", destPrefix, "--data-dir", dataDir}, extraArgs...)
		cmd := exec.Command("sh", args...)
		cmd.Env = append(os.Environ(),
			"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"MSF_SYSTEMD_UNIT_DIR="+unitDir,
			"MSF_SYSTEMD_RUN_DIR="+runDir,
			"LOG="+logFile,
		)
		out, runErr := cmd.CombinedOutput()
		rc := 0
		if runErr != nil {
			if ee, ok := runErr.(*exec.ExitError); ok {
				rc = ee.ExitCode()
			} else {
				t.Fatalf("exec install.sh: %v", runErr)
			}
		}
		evBytes, _ := os.ReadFile(logFile)
		binBytes, _ := os.ReadFile(origBin)
		return rc, string(out), string(evBytes), string(binBytes)
	}

	hasLiveMigrate := func(events string) bool {
		for _, line := range strings.Split(events, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "msf migrate ") && !strings.Contains(line, "--dry-run") {
				return true
			}
		}
		return false
	}

	t.Run("stop-fails-standard", func(t *testing.T) {
		mock := `#!/bin/sh
echo "systemctl $*" >> "$LOG"
case "$1" in
  stop) exit 1;;
  show) case "$3" in MainPID) echo 100;; NRestarts) echo 0;; esac;;
esac
exit 0
`
		rc, out, events, installed := runCase(t, mock)
		if rc == 0 {
			t.Fatalf("expected non-zero exit when systemctl stop fails; output=%s\nevents=%s", out, events)
		}
		if hasLiveMigrate(events) {
			t.Fatalf("live migrate ran despite failed stop!\nevents=%s", events)
		}
		if !strings.Contains(installed, "original-msf") {
			t.Fatalf("existing binary was overwritten despite failed stop: %q", installed)
		}
	})

	t.Run("stop-zero-but-mainpid-alive", func(t *testing.T) {
		mock := `#!/bin/sh
echo "systemctl $*" >> "$LOG"
case "$1" in
  stop) exit 0;;
  show) case "$3" in MainPID) echo 100;; NRestarts) echo 0;; esac;;
esac
exit 0
`
		rc, out, events, installed := runCase(t, mock)
		if rc == 0 {
			t.Fatalf("expected non-zero exit when MainPID stays 100 after stop; output=%s\nevents=%s", out, events)
		}
		if hasLiveMigrate(events) {
			t.Fatalf("live migrate ran while MainPID remained 100!\nevents=%s", events)
		}
		if !strings.Contains(installed, "original-msf") {
			t.Fatalf("existing binary was overwritten while MainPID remained alive: %q", installed)
		}
	})

	t.Run("no-start-on-active-service", func(t *testing.T) {
		mock := `#!/bin/sh
echo "systemctl $*" >> "$LOG"
case "$1" in
  stop) exit 1;;
  show) case "$3" in MainPID) echo 100;; NRestarts) echo 0;; esac;;
esac
exit 0
`
		rc, out, events, installed := runCase(t, mock, "--no-start")
		if rc == 0 {
			t.Fatalf("expected --no-start on active service to fail upfront; output=%s\nevents=%s", out, events)
		}
		if hasLiveMigrate(events) {
			t.Fatalf("live migrate ran under --no-start while service was active!\nevents=%s", events)
		}
		if !strings.Contains(installed, "original-msf") {
			t.Fatalf("existing binary was overwritten under --no-start on active service: %q", installed)
		}
	})

	t.Run("no-start-on-inactive-service-succeeds", func(t *testing.T) {
		mock := `#!/bin/sh
echo "systemctl $*" >> "$LOG"
case "$1" in
  is-active) exit 3;;
  show) case "$3" in MainPID) echo 0;; NRestarts) echo 0;; esac;;
esac
exit 0
`
		rc, out, events, installed := runCase(t, mock, "--no-start")
		if rc != 0 {
			t.Fatalf("expected --no-start on inactive service to succeed, rc=%d output=%s\nevents=%s", rc, out, events)
		}
		if !hasLiveMigrate(events) {
			t.Fatalf("expected live migrate to run on inactive --no-start install; events=%s", events)
		}
		if strings.Contains(installed, "original-msf") {
			t.Fatalf("expected binary to be replaced on valid inactive --no-start install")
		}
	})
}
