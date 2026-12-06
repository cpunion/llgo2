package llvm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/target"
)

// FindExternalXtensaClang locates Espressif's LLVM 22 clang driver for Layer-2
// Xtensa (ESP32 / ESP32-S3) IR-handoff when host LLVM 22 lacks the out-of-tree
// Xtensa target. Resolution order:
//  1. LLGO2_ESP_CLANG environment variable
//  2. xtensa-esp32-elf-clang / esp-clang on PATH
//  3. ~/.espressif/tools/esp-clang/*/esp-clang/bin/clang (newest installed)
func FindExternalXtensaClang() string {
	if p := os.Getenv("LLGO2_ESP_CLANG"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	for _, name := range []string{"xtensa-esp32-elf-clang", "esp-clang"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		matches, _ := filepath.Glob(filepath.Join(home, ".espressif", "tools", "esp-clang", "*", "esp-clang", "bin", "clang"))
		if len(matches) > 0 {
			sort.Strings(matches)
			return matches[len(matches)-1]
		}
	}
	return ""
}

// compileIRViaExternalClang implements Layer-2 LLVM 22 IR-handoff: compiles
// verified LLVM 22 textual IR emitted by llgo2's upstream LLVM 22 session into
// a target ELF object file via Espressif's LLVM 22 esp-clang without forking or
// downgrading host LLVM 22.
func compileIRViaExternalClang(spec *target.Spec, irText string, opt backend.OptLevel, fnSections bool) ([]byte, error) {
	clangBin := FindExternalXtensaClang()
	if clangBin == "" {
		return nil, fmt.Errorf(
			"target %q is not built into host LLVM 22; install Espressif LLVM 22 (esp-clang) or set LLGO2_ESP_CLANG=/path/to/esp-clang (note: 'llgo2 ir -target %s' works without esp-clang)",
			spec.Triple, spec.Name,
		)
	}
	tmpDir, err := os.MkdirTemp("", "llgo2-ir-handoff-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	irPath := filepath.Join(tmpDir, "unit.ll")
	objPath := filepath.Join(tmpDir, "unit.o")
	if err := os.WriteFile(irPath, []byte(irText), 0o644); err != nil {
		return nil, err
	}

	optFlag := "-O0"
	switch opt {
	case backend.OptO1:
		optFlag = "-O1"
	case backend.OptO2:
		optFlag = "-O2"
	case backend.OptO3:
		optFlag = "-O3"
	case backend.OptOs:
		optFlag = "-Os"
	case backend.OptOz:
		optFlag = "-Oz"
	}

	args := []string{"--target=" + spec.Triple}
	if spec.CPU != "" {
		args = append(args, "-mcpu="+spec.CPU)
	}
	args = append(args, optFlag)
	if fnSections {
		args = append(args, "-ffunction-sections", "-fdata-sections")
	}
	args = append(args, "-x", "ir", "-c", irPath, "-o", objPath)

	cmd := exec.Command(clangBin, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("external LLVM 22 IR handoff (%s %s) failed: %v\n%s", clangBin, spec.Triple, err, string(out))
	}
	return os.ReadFile(objPath)
}
