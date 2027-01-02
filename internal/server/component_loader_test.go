package server

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildMinimalELF64WithInterp(t *testing.T, machine elf.Machine, interp string) []byte {
	t.Helper()
	var buf bytes.Buffer
	interpBytes := append([]byte(interp), 0)
	ehdrSize := uint64(64)
	phdrSize := uint64(56)
	interpOffset := ehdrSize + phdrSize

	hdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F',
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
		},
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     ehdrSize,
		Ehsize:    uint16(ehdrSize),
		Phentsize: uint16(phdrSize),
		Phnum:     1,
	}
	if err := binary.Write(&buf, binary.LittleEndian, hdr); err != nil {
		t.Fatal(err)
	}
	ph := elf.Prog64{
		Type:   uint32(elf.PT_INTERP),
		Flags:  uint32(elf.PF_R),
		Off:    interpOffset,
		Filesz: uint64(len(interpBytes)),
		Memsz:  uint64(len(interpBytes)),
		Align:  1,
	}
	if err := binary.Write(&buf, binary.LittleEndian, ph); err != nil {
		t.Fatal(err)
	}
	buf.Write(interpBytes)
	return buf.Bytes()
}

func TestDetectLinuxLibcFlavorAndSingBoxAssetPreference(t *testing.T) {
	glibcRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(glibcRoot, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(glibcRoot, "lib", "ld-linux-aarch64.so.1"), []byte("ld"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectLinuxLibcFlavorFromRoot(glibcRoot, "arm64"); got != "glibc" {
		t.Fatalf("glibcRoot flavor = %q, want glibc", got)
	}
	glibcAssets := singBoxLinuxAssetNamesForLibc("1.14.12-reF1nd", "arm64", false, "glibc")
	if len(glibcAssets) == 0 || glibcAssets[0] != "sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz" {
		t.Fatalf("glibc arm64 assets = %v", glibcAssets)
	}

	muslRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(muslRoot, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(muslRoot, "lib", "ld-musl-aarch64.so.1"), []byte("musl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectLinuxLibcFlavorFromRoot(muslRoot, "arm64"); got != "musl" {
		t.Fatalf("muslRoot flavor = %q, want musl", got)
	}
	muslAssets := singBoxLinuxAssetNamesForLibc("1.14.12-reF1nd", "arm64", false, "musl")
	if len(muslAssets) == 0 || muslAssets[0] != "sing-box-1.14.12-reF1nd-linux-arm64-musl.tar.gz" {
		t.Fatalf("musl arm64 assets = %v", muslAssets)
	}
	muslV3 := singBoxLinuxAssetNamesForLibc("1.14.12-reF1nd", "amd64", true, "musl")
	if len(muslV3) < 2 || muslV3[0] != "sing-box-1.14.12-reF1nd-linux-amd64v3-musl.tar.gz" || muslV3[1] != "sing-box-1.14.12-reF1nd-linux-amd64-musl.tar.gz" {
		t.Fatalf("musl amd64v3 assets = %v", muslV3)
	}

	// Minimal static initramfs with no glibc loader must also prefer musl.
	emptyRoot := t.TempDir()
	if got := detectLinuxLibcFlavorFromRoot(emptyRoot, "amd64"); got != "musl" {
		t.Fatalf("emptyRoot flavor = %q, want musl", got)
	}
}

func TestCheckELFInterpreterFromRoot(t *testing.T) {
	elfBytes := buildMinimalELF64WithInterp(t, elf.EM_AARCH64, "/lib/ld-linux-aarch64.so.1")
	f, err := elf.NewFile(bytes.NewReader(elfBytes))
	if err != nil {
		t.Fatalf("elf.NewFile: %v", err)
	}
	defer f.Close()

	// Missing interpreter on pure-musl/minimal root must fail with a clear diagnostic.
	muslRoot := t.TempDir()
	if err := checkELFInterpreterFromRoot(f, muslRoot); err == nil || !strings.Contains(err.Error(), "/lib/ld-linux-aarch64.so.1") {
		t.Fatalf("expected missing PT_INTERP error mentioning /lib/ld-linux-aarch64.so.1, got: %v", err)
	}

	// Present interpreter on glibc root passes cleanly.
	glibcRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(glibcRoot, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(glibcRoot, "lib", "ld-linux-aarch64.so.1"), []byte("ld"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkELFInterpreterFromRoot(f, glibcRoot); err != nil {
		t.Fatalf("expected checkELFInterpreterFromRoot to succeed on glibc root, got: %v", err)
	}
}
