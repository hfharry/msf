package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCoreRollbackBackupLifetime(t *testing.T) {
	failure := errors.New("simulated failure")
	for _, stage := range []string{"binary", "persist", "restart", "probe", "success", "stopped"} {
		t.Run(stage, func(t *testing.T) {
			root := t.TempDir()
			backup := filepath.Join(root, "backup")
			target := filepath.Join(root, "target")
			if err := os.WriteFile(backup, []byte("previous"), 0755); err != nil {
				t.Fatal(err)
			}
			if stage == "binary" {
				if err := os.Mkdir(target, 0700); err != nil {
					t.Fatal(err)
				}
			}
			var calls string
			step := func(name string) error {
				calls += name + " "
				if name == stage {
					return failure
				}
				return nil
			}
			ops := mihomoCoreSwitchOps{
				PersistCore: func(core string) error {
					if core != "meta" {
						t.Fatalf("unexpected core %q", core)
					}
					return step("persist")
				},
				Restart: func(context.Context) error { return step("restart") },
				Probe:   func() error { return step("probe") },
			}
			err := new(App).rollbackMihomoCoreSwitch(target, backup, true, "meta", stage != "stopped", ops)
			wantCalls := map[string]string{
				"binary":  "",
				"persist": "persist ",
				"restart": "persist restart ",
				"probe":   "persist restart probe ",
				"success": "persist restart probe ",
				"stopped": "persist ",
			}
			if calls != wantCalls[stage] {
				t.Fatalf("calls = %q, want %q", calls, wantCalls[stage])
			}
			data, readErr := os.ReadFile(backup)
			if stage == "success" || stage == "stopped" {
				if err != nil || !os.IsNotExist(readErr) {
					t.Fatalf("rollback = %v, backup read = %v", err, readErr)
				}
			} else {
				if err == nil || readErr != nil || string(data) != "previous" {
					t.Fatalf("rollback = %v, backup = %q, read = %v", err, data, readErr)
				}
				if stage != "binary" && !errors.Is(err, failure) {
					t.Fatalf("missing cause: %v", err)
				}
			}
			if stage != "binary" {
				got, err := os.ReadFile(target)
				if err != nil || string(got) != "previous" {
					t.Fatalf("restored binary = %q, read = %v", got, err)
				}
			}
		})
	}
}

func TestMihomoCoreSwitchRetainsEarlierBackup(t *testing.T) {
	app := newTestApp(t)
	writeMihomoActiveConfig(t, app)
	writeInstalledMihomoBinary(t, app, "original")
	candidate := mihomoCoreCandidate{Binary: writeCandidateScript(t, app, false)}
	defer candidate.cleanup()

	configErr := errors.New("configuration restore failed")
	ops := mihomoCoreSwitchOps{
		CurrentCore:   func() string { return "meta" },
		Running:       func() bool { return true },
		Restart:       func(context.Context) error { return os.ErrPermission },
		Probe:         func() error { return nil },
		PersistCore:   func(string) error { t.Fatal("persisted after failed recovery"); return nil },
		RestoreConfig: func() error { return configErr },
	}
	_, err := app.switchMihomoCoreWithOps(context.Background(), "smart", candidate, ops)
	if !errors.Is(err, os.ErrPermission) || !errors.Is(err, configErr) {
		t.Fatalf("expected both errors, got %v", err)
	}
	pattern := filepath.Join(app.DataDir, "data", "mihomo-core-switch-backup-*")
	backups, err := filepath.Glob(pattern)
	if err != nil || len(backups) != 1 {
		t.Fatalf("backups: %v, error: %v", backups, err)
	}

	writeInstalledMihomoBinary(t, app, "second")
	ops.Restart = func(context.Context) error { return nil }
	ops.PersistCore = func(string) error { return nil }
	if _, err := app.switchMihomoCoreWithOps(context.Background(), "smart", candidate, ops); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(backups[0])
	if err != nil || string(data) != "original" {
		t.Fatalf("previous backup = %q, error = %v", data, err)
	}
}
