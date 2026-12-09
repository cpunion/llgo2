package flash

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/target"
)

func TestDFUZipAndFlashDryRun(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "app.zip")
	if err := firmware.WriteDFUZipFromBytes([]byte{0x01, 0x02, 0x03, 0x04}, zipPath); err != nil {
		t.Fatalf("WriteDFUZipFromBytes failed: %v", err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open DFU zip: %v", err)
	}
	defer zr.Close()
	got := map[string]bool{}
	for _, f := range zr.File {
		got[f.Name] = true
	}
	for _, want := range []string{"application.bin", "application.dat", "manifest.json"} {
		if !got[want] {
			t.Fatalf("DFU zip missing %s (got %v)", want, got)
		}
	}

	// Verify flash command expansion & dry-run for command and openocd methods.
	dummyELF := filepath.Join(dir, "fw.elf")
	if err := os.WriteFile(dummyELF, []byte("ELF"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := &target.Spec{
		Name:         "test-board",
		FlashMethod:  "command",
		FlashCommand: "esptool.py --port {port} write_flash 0x0 {elf}",
		SpecDir:      filepath.Join(dir, "targets"),
	}
	argv, err := ExpandCommand(spec, dummyELF, "/dev/ttyUSB0", dir)
	if err != nil {
		t.Fatalf("ExpandCommand failed: %v", err)
	}
	if strings.Join(argv, " ") != "esptool.py --port /dev/ttyUSB0 write_flash 0x0 "+dummyELF {
		t.Fatalf("unexpected argv: %v", argv)
	}
	if err := Flash(Options{Spec: spec, ELFPath: dummyELF, Port: "/dev/ttyUSB0", DryRun: true}); err != nil {
		t.Fatalf("Flash(command, DryRun) failed: %v", err)
	}
	ocdSpec := &target.Spec{
		Name:             "test-ocd",
		FlashMethod:      "openocd",
		OpenOCDInterface: "cmsis-dap",
		OpenOCDTransport: "swd",
		OpenOCDTarget:    "rp2040",
	}
	if err := Flash(Options{Spec: ocdSpec, ELFPath: dummyELF, DryRun: true}); err != nil {
		t.Fatalf("Flash(openocd, DryRun) failed: %v", err)
	}
}
