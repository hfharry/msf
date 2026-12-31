//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDaemonInstallerRecovery(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("installer simulation requires an unprivileged user")
	}
	const label = "io.github.scoltzero.msf.daemon"
	const helper = "Library/PrivilegedHelperTools/" + label
	const plist = "Library/LaunchDaemons/" + label + ".plist"
	src, err := os.ReadFile("../../macos/MSFMenuBar/Resources/msf-daemon-installer.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Keep the production root check and absolute paths out of the simulator.
	script := strings.NewReplacer(
		"$(/usr/bin/id -u)", "0", "-o root -g wheel ", "",
		"\"/Library/", "\"./Library/", " /Library/", " ./Library/",
		"/private/tmp/msf-repair.", "./msf-repair.",
		"/bin/launchctl", "./launchctl", "/bin/sleep", "/usr/bin/true",
		"/usr/bin/codesign", "/usr/bin/true", "/usr/bin/xattr", "/usr/bin/false",
		"/usr/bin/plutil", "/usr/bin/true", "/usr/bin/log show", "/usr/bin/true",
		"/usr/sbin/lsof", "./lsof",
	).Replace(string(src))
	for _, fault := range []string{"bootstrap", "busy", "pair", "first", "no-listener"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0755); err != nil {
					t.Fatal(err)
				}
			}
			write("installer", script)
			write("launchctl", `#!/bin/sh
case "$1" in
 print) test -f loaded ;;
 bootout) test ! -f busy && rm -f loaded ;;
 bootstrap) if test -f reject; then mv reject attempted; exit 1; fi; touch loaded ;;
 enable) test -f loaded ;;
 kickstart) test -f loaded || exit 1; echo 4711 ;;
 *) exit 1 ;;
esac
`)
			write("lsof", `#!/bin/sh
# Only the previous helper can open its listener in the failed upgrade case.
case " $* " in
 *" -a -p 4711 -iTCP@127.0.0.1:7777 -sTCP:LISTEN "*) ;;
 *) exit 1 ;;
esac
if test -f no-listener && test "$(cat Library/LaunchDaemons/*.plist)" = new; then
  touch checked
  exit 1
fi
echo 4711
`)
			write("app/Contents/Library/HelperTools/"+label, `#!/bin/sh
touch paired
test ! -f pair || exit 1
echo menu-bar-token:msf_local_fixture
`)
			write("app/Contents/Resources/"+label+".legacy.plist", "new")
			if fault != "first" {
				write(helper, "old")
				write(plist, "old")
				write("loaded", "")
			}
			action := "install"
			switch fault {
			case "busy":
				write("busy", "")
				action = "uninstall"
			case "no-listener":
				write("no-listener", "")
			case "pair":
				write("pair", "")
			default:
				write("reject", "")
			}
			cmd := exec.Command("/bin/zsh", "-f", "installer", action, "app")
			cmd.Dir = dir
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("expected failure: %s", out)
			}
			for _, path := range []string{helper, plist, "loaded"} {
				b, err := os.ReadFile(filepath.Join(dir, path))
				if fault == "first" {
					if !os.IsNotExist(err) {
						t.Errorf("unexpected %s", path)
					}
				} else if err != nil || (path != "loaded" && string(b) != "old") {
					t.Errorf("did not restore %s", path)
				}
			}
			for path, want := range map[string]bool{"checked": fault == "no-listener", "paired": fault == "pair", "attempted": fault == "bootstrap" || fault == "first"} {
				if _, err := os.Stat(filepath.Join(dir, path)); (err == nil) != want {
					t.Errorf("unexpected marker %s", path)
				}
			}
			if files, err := filepath.Glob(filepath.Join(dir, "msf-repair.*")); err != nil || len(files) != 0 {
				t.Errorf("temporary backups remain: %v", files)
			}
		})
	}
}
