//go:build darwin || linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallerRejectsFailedMigrationBeforeReplacingBinary(t *testing.T) {
	root := t.TempDir()
	prefix := filepath.Join(root, "test prefix")
	tools := filepath.Join(root, "tools")
	dest := filepath.Join(prefix, "bin", "msf")
	for _, dir := range []string{tools, filepath.Dir(dest)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Isolate the script from host service managers even when running as root.
	for _, name := range []string{"dirname", "mkdir", "install", "mv", "rm"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(tools, "id"), "#!/bin/sh\necho 0\n")
	script, err := os.ReadFile("../../packaging/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "install.sh"), string(script))
	write(dest, "previous")
	write(filepath.Join(root, "msf"), `#!/bin/sh
case "$1" in
 version) exit 0 ;;
 migrate) echo attempted > "$3/attempt"; exit 42 ;;
 *) exit 99 ;;
esac
`)
	dir := filepath.Join(root, "test data")
	cmd := exec.Command("/bin/sh", filepath.Join(root, "install.sh"), "--prefix", prefix, "--data-dir", dir, "--no-start")
	cmd.Env = []string{"PATH=" + tools}
	if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState.ExitCode() != 42 {
		t.Fatalf("expected migration failure, got %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "attempt")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != "previous" {
		t.Errorf("previous executable lost: %v", err)
	}
	if tmp, err := filepath.Glob(filepath.Join(prefix, "bin", ".msf.new.*")); err != nil || len(tmp) != 0 {
		t.Errorf("staged files left: %v, %v", tmp, err)
	}
}

func TestNullInputDoesNotAuthorizeInteractiveUninstall(t *testing.T) {
	dev, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	old := os.Stdin
	os.Stdin = dev
	defer func() { os.Stdin = old }()
	if _, err := resolveUninstallPurge(uninstallOptions{Purge: true}); err == nil {
		t.Fatal("null input must reject purge without --yes before stopping the service")
	}
}

func TestUninstallScriptRejectsUnconfirmedPurgeBeforeDelegatingToInstalledBinary(t *testing.T) {
	root := t.TempDir()
	prefix := filepath.Join(root, "prefix")
	tools := filepath.Join(root, "tools")
	dest := filepath.Join(prefix, "bin", "msf")
	for _, dir := range []string{tools, filepath.Dir(dest)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"grep", "tr", "printf"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(tools, name)); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(tools, "id"), "#!/bin/sh\necho 0\n")
	script, err := os.ReadFile("../../packaging/uninstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(root, "uninstall.sh")
	write(scriptPath, string(script))
	marker := filepath.Join(root, "delegated")
	write(dest, "#!/bin/sh\necho \"$@\" > '"+marker+"'\nexit 0\n")

	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "non-interactive purge without yes",
			args: []string{"--prefix", prefix, "--data-dir", filepath.Join(root, "data"), "--purge"},
			want: "--yes",
		},
		{
			name: "purge and keep-data conflict",
			args: []string{"--prefix", prefix, "--data-dir", filepath.Join(root, "data"), "--purge", "--keep-data", "--yes"},
			want: "cannot be used together",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(marker)
			cmd := exec.Command("/bin/sh", append([]string{scriptPath}, tc.args...)...)
			cmd.Env = []string{"PATH=" + tools}
			devNull, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			defer devNull.Close()
			cmd.Stdin = devNull
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected non-zero exit, got success: %s", out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("expected output containing %q, got %q", tc.want, string(out))
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("uninstall.sh delegated to installed binary before validating purge flags: stat err=%v", statErr)
			}
		})
	}
}

func TestInstallerRollsBackBinaryAndUnitWhenSystemdFails(t *testing.T) {
	setup := func(t *testing.T, failStep string, upgrade bool) (root, prefix, dataDir, unitDir, runDir, stateDir, tools, scriptPath string) {
		t.Helper()
		root = t.TempDir()
		prefix = filepath.Join(root, "prefix")
		dataDir = filepath.Join(root, "data")
		unitDir = filepath.Join(root, "systemd-units")
		runDir = filepath.Join(root, "run-systemd")
		stateDir = filepath.Join(root, "state")
		tools = filepath.Join(root, "tools")
		dest := filepath.Join(prefix, "bin", "msf")
		for _, dir := range []string{tools, filepath.Dir(dest), dataDir, unitDir, runDir, stateDir} {
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"dirname", "mkdir", "install", "mv", "rm", "chmod", "cat", "awk", "cp"} {
			path, err := exec.LookPath(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path, filepath.Join(tools, name)); err != nil {
				t.Fatal(err)
			}
		}
		write := func(path, body string, mode os.FileMode) {
			t.Helper()
			if err := os.WriteFile(path, []byte(body), mode); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(tools, "id"), "#!/bin/sh\necho 0\n", 0755)
		write(filepath.Join(tools, "systemctl"), `#!/bin/sh
cmd="$1"
svc="${2:-}"
state_dir="$MOCK_STATE_DIR"
enabled_file="$state_dir/enabled"
active_file="$state_dir/active"
if [ -n "${MOCK_FAIL_STEP:-}" ] && [ "$cmd" = "$MOCK_FAIL_STEP" ]; then
  if [ ! -f "$state_dir/failed-once" ]; then
    echo "$cmd" > "$state_dir/failed-once"
    echo "mock systemctl failure: $cmd" >&2
    exit 17
  fi
fi
case "$cmd" in
  daemon-reload) exit 0 ;;
  is-enabled)
    [ -f "$enabled_file" ] && exit 0 || exit 1
    ;;
  is-active)
    [ -f "$active_file" ] && exit 0 || exit 3
    ;;
  enable)
    echo "$svc" > "$enabled_file"
    exit 0
    ;;
  disable)
    rm -f "$enabled_file"
    exit 0
    ;;
  restart|start)
    echo "$svc" > "$active_file"
    exit 0
    ;;
  stop)
    rm -f "$active_file"
    exit 0
    ;;
  *) exit 0 ;;
esac
`, 0755)
		script, err := os.ReadFile("../../packaging/install.sh")
		if err != nil {
			t.Fatal(err)
		}
		scriptPath = filepath.Join(root, "install.sh")
		write(scriptPath, string(script), 0755)
		write(filepath.Join(root, "msf"), `#!/bin/sh
case "$1" in
  version) exit 0 ;;
  migrate) exit 0 ;;
  *) exit 99 ;;
esac
`, 0755)
		if upgrade {
			write(dest, "previous", 0755)
			write(filepath.Join(unitDir, "msf.service"), "previous-unit\n", 0644)
			write(filepath.Join(stateDir, "enabled"), "msf\n", 0644)
			write(filepath.Join(stateDir, "active"), "msf\n", 0644)
		}
		_ = failStep
		return
	}

	assertNoLeftovers := func(t *testing.T, prefix, unitDir string) {
		t.Helper()
		for _, pattern := range []string{
			filepath.Join(prefix, "bin", ".msf.new.*"),
			filepath.Join(prefix, "bin", ".msf.prev.*"),
			filepath.Join(unitDir, ".msf.service.new.*"),
			filepath.Join(unitDir, ".msf.service.prev.*"),
		} {
			matches, err := filepath.Glob(pattern)
			if err != nil || len(matches) != 0 {
				t.Errorf("leftover temp/backup files for %s: %v (err=%v)", pattern, matches, err)
			}
		}
	}

	cases := []struct {
		name     string
		failStep string
		upgrade  bool
		readonly bool
	}{
		{name: "upgrade-unit-dir-readonly", upgrade: true, readonly: true},
		{name: "upgrade-daemon-reload-fail", failStep: "daemon-reload", upgrade: true},
		{name: "upgrade-enable-fail", failStep: "enable", upgrade: true},
		{name: "upgrade-restart-fail", failStep: "restart", upgrade: true},
		{name: "fresh-restart-fail", failStep: "restart", upgrade: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.readonly && os.Geteuid() == 0 {
				t.Skip("readonly directory check is bypassed when running as root")
			}
			_, prefix, dataDir, unitDir, runDir, stateDir, tools, scriptPath := setup(t, tc.failStep, tc.upgrade)
			if tc.readonly {
				if err := os.Chmod(unitDir, 0555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(unitDir, 0755) })
			}
			cmd := exec.Command("/bin/sh", scriptPath, "--prefix", prefix, "--data-dir", dataDir)
			cmd.Env = []string{
				"PATH=" + tools,
				"MSF_SYSTEMD_UNIT_DIR=" + unitDir,
				"MSF_SYSTEMD_RUN_DIR=" + runDir,
				"MOCK_STATE_DIR=" + stateDir,
				"MOCK_FAIL_STEP=" + tc.failStep,
			}
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected install.sh to fail for %s, got success: %s", tc.name, out)
			}
			if tc.readonly {
				_ = os.Chmod(unitDir, 0755)
			}
			dest := filepath.Join(prefix, "bin", "msf")
			unitPath := filepath.Join(unitDir, "msf.service")
			if tc.upgrade {
				gotBin, readErr := os.ReadFile(dest)
				if readErr != nil || string(gotBin) != "previous" {
					t.Errorf("expected previous binary restored, got %q err=%v", string(gotBin), readErr)
				}
				gotUnit, readErr := os.ReadFile(unitPath)
				if readErr != nil || string(gotUnit) != "previous-unit\n" {
					t.Errorf("expected previous unit restored, got %q err=%v", string(gotUnit), readErr)
				}
				if _, err := os.Stat(filepath.Join(stateDir, "enabled")); err != nil {
					t.Errorf("expected service enabled state restored: %v", err)
				}
				if _, err := os.Stat(filepath.Join(stateDir, "active")); err != nil {
					t.Errorf("expected service active state restored: %v", err)
				}
			} else {
				if _, err := os.Stat(dest); !os.IsNotExist(err) {
					t.Errorf("expected freshly installed binary cleaned up, stat err=%v", err)
				}
				if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
					t.Errorf("expected freshly installed unit cleaned up, stat err=%v", err)
				}
			}
			assertNoLeftovers(t, prefix, unitDir)
		})
	}
}
