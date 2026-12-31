package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRestoreFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigArchiveLateConflictLeavesOriginal(t *testing.T) {
	root := t.TempDir()
	src, dest := filepath.Join(root, "src"), filepath.Join(root, "dest")
	writeRestoreFixture(t, filepath.Join(src, "a"), "new")
	writeRestoreFixture(t, filepath.Join(src, "b", "child"), "nested")
	writeRestoreFixture(t, filepath.Join(dest, "a"), "old")
	writeRestoreFixture(t, filepath.Join(dest, "b"), "file")
	b, err := zipDir(src)
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "archive.zip")
	writeRestoreFixture(t, archive, string(b))
	if err := restoreZipToDir(archive, dest); err == nil {
		t.Fatal("accepted conflicting directory")
	}
	if got, err := os.ReadFile(filepath.Join(dest, "a")); err != nil || string(got) != "old" {
		t.Fatalf("first file = %q, %v", got, err)
	}
}

func TestConfigArchiveAppliedSelection(t *testing.T) {
	for _, scenario := range []string{"invalid", "history failure", "success", "mihomo only"} {
		t.Run(scenario, func(t *testing.T) {
			app := newTestApp(t)
			selected := mihomoUserConfigsRelDir + "/sample.yaml"
			app.setMihomoConfigMode("custom")
			app.setSetting(mihomoAppliedUserConfigKey, selected)
			old, candidate := testMihomoConfigYAML("Old"), testMihomoConfigYAML("New")
			writeRestoreFixture(t, filepath.Join(app.DataDir, selected), old)
			writeRestoreFixture(t, filepath.Join(app.DataDir, mihomoActiveConfigRelPath), old)
			other := filepath.Join(app.DataDir, "configs/mihomo/untouched.txt")
			writeRestoreFixture(t, other, "keep")
			if scenario == "invalid" {
				candidate = "invalid: ["
			}
			if scenario == "history failure" {
				if _, err := app.DB.Exec(`CREATE TRIGGER fail_history BEFORE INSERT ON config_histories
					BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
					t.Fatal(err)
				}
			}
			src := t.TempDir()
			base := "configs"
			if scenario == "mihomo only" {
				base = "configs/mihomo"
			}
			writeRestoreFixture(t, filepath.Join(src, strings.TrimPrefix(selected, base+"/")), candidate)
			data, err := zipDir(src)
			if err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(app.DataDir, "backups/test.zip")
			writeRestoreFixture(t, archive, string(data))
			want := old
			if scenario == "mihomo only" {
				if err := app.restoreConfigArchive(t.Context(), archive, base); err != nil {
					t.Fatal(err)
				}
				want = candidate
			} else {
				w := httptest.NewRecorder()
				app.handleConfigRestore(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"test.zip"}`)))
				if scenario == "success" {
					if w.Code != 200 {
						t.Fatalf("restore failed: %s", w.Body.String())
					}
					want = candidate
				} else if w.Code < 400 {
					t.Fatal("restore should fail")
				}
			}
			if got := app.setting(mihomoAppliedUserConfigKey, ""); got != selected {
				t.Fatalf("selection = %q", got)
			}
			for _, path := range []string{selected, mihomoActiveConfigRelPath} {
				got, err := app.readTextFile(path)
				expected := want
				if path == mihomoActiveConfigRelPath && want == candidate {
					expected = app.injectMihomoControllerSecret(want)
				}
				if err != nil || got != expected {
					t.Fatalf("%s has wrong contents after restore: %v", path, err)
				}
			}
			if got, err := os.ReadFile(other); err != nil || string(got) != "keep" {
				t.Fatalf("unrelated file = %q, %v", got, err)
			}
		})
	}
}

func TestConfigArchiveValidatesStagedSmartModel(t *testing.T) {
	for _, valid := range []bool{true, false} {
		name := "archive_has_valid_model"
		if !valid {
			name = "archive_breaks_live_model"
		}
		t.Run(name, func(t *testing.T) {
			a := newTestApp(t)
			if _, err := a.insertSetupSnapshot(SetupConfig{MihomoCoreType: "smart"}, true); err != nil {
				t.Fatal(err)
			}
			if a.selectedMihomoCoreType() != "smart" {
				t.Fatal("fixture needs smart")
			}
			selected := mihomoUserConfigsRelDir + "/sample.yaml"
			a.setMihomoConfigMode("custom")
			a.setSetting(mihomoAppliedUserConfigKey, selected)
			old := testMihomoConfigYAML("Old")
			writeRestoreFixture(t, filepath.Join(a.DataDir, selected), old)
			writeRestoreFixture(t, filepath.Join(a.DataDir, mihomoActiveConfigRelPath), old)
			src := t.TempDir()
			config := strings.Replace(testMihomoConfigYAML("Smart"), "type: select", "type: smart\n    uselightgbm: true", 1)
			writeRestoreFixture(t, filepath.Join(src, "user_configs/sample.yaml"), config)
			spec := mihomoSmartResourceSpecs()["lightgbm"]
			body := []byte("verified model payload")
			target := filepath.Join(src, spec.FileName)
			if !valid {
				writeRestoreFixture(t, target, strings.Repeat("x", len(body)))
				target = a.smartResourceTarget(spec)
			}
			writeRestoreFixture(t, target, string(body))
			receipt := smartResourceReceipt{Digest: testDigest(body), Size: int64(len(body)), SourceURL: spec.Source, VerificationSource: smartResourceVerificationSource}
			if err := writeSmartResourceReceipt(smartResourceReceiptPath(target), receipt); err != nil {
				t.Fatal(err)
			}
			if a.installedSmartResourceState(spec).Verified == valid {
				t.Fatal("unexpected initial state")
			}
			data, err := zipDir(src)
			if err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(t.TempDir(), "archive.zip")
			writeRestoreFixture(t, archive, string(data))
			err = a.restoreConfigArchive(t.Context(), archive, "configs/mihomo")
			if !valid {
				for _, path := range []string{selected, mihomoActiveConfigRelPath} {
					if got, readErr := a.readTextFile(path); readErr != nil || got != old {
						t.Errorf("changed %s after rejected archive: %v", path, readErr)
					}
				}
			}
			verified := a.installedSmartResourceState(spec).Verified
			if (err == nil) != valid || !verified {
				t.Errorf("archive valid=%v, restore error=%v, live verified after restore=%v", valid, err, verified)
			}
		})
	}
}
