//go:build darwin || linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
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
