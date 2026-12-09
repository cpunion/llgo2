// Package flash implements pure-Go (zero external dependencies) embedded board
// flashing compatible with TinyGo/llgo target JSON specs:
//   - command: templated external flasher ({bin}, {hex}, {uf2}, {elf}, {zip}, {port}, {root})
//   - openocd: OpenOCD SWD/JTAG programming
//   - msd: USB Mass Storage Device copy (UF2/BIN bootloader drives)
//   - bmp: Black Magic Probe via GDB
package flash

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/target"
)

// Options configures a board flashing operation.
type Options struct {
	Spec    *target.Spec
	ELFPath string
	Port    string
	DryRun  bool
	Verbose bool
}

// Flash programs an embedded ELF image onto the board specified by opts.Spec.
func Flash(opts Options) error {
	if opts.Spec == nil {
		return fmt.Errorf("flash: target spec is required")
	}
	method := strings.ToLower(strings.TrimSpace(opts.Spec.FlashMethod))
	if method == "" && opts.Spec.FlashCommand != "" {
		method = "command"
	}
	if method == "" {
		return fmt.Errorf("flash: target %q does not define flash-method or flash-command", opts.Spec.Name)
	}

	if opts.Spec.Flash1200BpsReset && opts.Port != "" && !opts.DryRun {
		_ = Touch1200Bps(opts.Port)
		time.Sleep(500 * time.Millisecond)
	}

	switch method {
	case "command":
		return flashCommand(opts)
	case "openocd":
		return flashOpenOCD(opts)
	case "msd":
		return flashMSD(opts)
	case "bmp":
		return flashBMP(opts)
	default:
		return fmt.Errorf("flash: unsupported flash-method %q for target %q", method, opts.Spec.Name)
	}
}

// ExpandCommand builds the argv slice for a `flash-command` template,
// generating any needed converted firmware artifacts inside tmpDir.
func ExpandCommand(spec *target.Spec, elfPath, port, tmpDir string) ([]string, error) {
	tmpl := strings.TrimSpace(spec.FlashCommand)
	if tmpl == "" {
		return nil, fmt.Errorf("flash: target %q has empty flash-command", spec.Name)
	}
	repl := map[string]string{
		"{elf}":  elfPath,
		"{port}": port,
		"{root}": filepath.Dir(spec.SpecDir),
	}
	ensureFmt := func(token, ext, fwFmt string) error {
		if !strings.Contains(tmpl, token) {
			return nil
		}
		out := filepath.Join(tmpDir, "firmware"+ext)
		if err := firmware.ConvertELF(elfPath, out, fwFmt, spec.UF2FamilyID); err != nil {
			return err
		}
		repl[token] = out
		return nil
	}
	binFmt := "bin"
	if strings.HasPrefix(strings.ToLower(spec.BinaryFormat), "esp32") {
		binFmt = strings.ToLower(spec.BinaryFormat)
	}
	if err := ensureFmt("{bin}", ".bin", binFmt); err != nil {
		return nil, err
	}
	if err := ensureFmt("{hex}", ".hex", "hex"); err != nil {
		return nil, err
	}
	if err := ensureFmt("{uf2}", ".uf2", "uf2"); err != nil {
		return nil, err
	}
	if err := ensureFmt("{zip}", ".zip", "zip"); err != nil {
		return nil, err
	}
	if strings.Contains(tmpl, "{port}") && port == "" {
		p, err := DiscoverSerialPort()
		if err != nil {
			return nil, fmt.Errorf("flash: {port} required by %q (pass -port): %w", spec.Name, err)
		}
		repl["{port}"] = p
	}
	expanded := tmpl
	for k, v := range repl {
		expanded = strings.ReplaceAll(expanded, k, v)
	}
	parts := splitCommand(expanded)
	if len(parts) == 0 {
		return nil, fmt.Errorf("flash: empty expanded flash-command for %q", spec.Name)
	}
	return parts, nil
}

func flashCommand(opts Options) error {
	tmpDir, err := os.MkdirTemp("", "llgo2-flash-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	parts, err := ExpandCommand(opts.Spec, opts.ELFPath, opts.Port, tmpDir)
	if err != nil {
		return err
	}
	if opts.DryRun || opts.Verbose {
		fmt.Fprintf(os.Stderr, "%s\n", strings.Join(parts, " "))
	}
	if opts.DryRun {
		return nil
	}
	cmd := exec.Command(parts[0], parts[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func flashOpenOCD(opts Options) error {
	spec := opts.Spec
	args := []string{}
	if spec.OpenOCDInterface != "" {
		args = append(args, "-f", "interface/"+spec.OpenOCDInterface+".cfg")
	}
	if spec.OpenOCDTransport != "" {
		args = append(args, "-c", "transport select "+spec.OpenOCDTransport)
	}
	if spec.OpenOCDTarget != "" {
		args = append(args, "-f", "target/"+spec.OpenOCDTarget+".cfg")
	}
	for _, c := range spec.OpenOCDCommands {
		args = append(args, "-c", c)
	}
	prog := fmt.Sprintf("program %s reset exit", filepath.ToSlash(opts.ELFPath))
	args = append(args, "-c", prog)
	if opts.DryRun || opts.Verbose {
		fmt.Fprintf(os.Stderr, "openocd %s\n", strings.Join(args, " "))
	}
	if opts.DryRun {
		return nil
	}
	cmd := exec.Command("openocd", args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func flashMSD(opts Options) error {
	spec := opts.Spec
	fwName := spec.MSDFirmwareName
	if fwName == "" {
		fwName = "firmware.uf2"
	}
	fwFmt := "uf2"
	if strings.HasSuffix(strings.ToLower(fwName), ".hex") {
		fwFmt = "hex"
	} else if strings.HasSuffix(strings.ToLower(fwName), ".bin") {
		fwFmt = "bin"
	}
	tmpDir, err := os.MkdirTemp("", "llgo2-msd-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	src := filepath.Join(tmpDir, fwName)
	if err := firmware.ConvertELF(opts.ELFPath, src, fwFmt, spec.UF2FamilyID); err != nil {
		return err
	}
	mountDir, err := findMSDVolume(spec.MSDVolumeName)
	if err != nil {
		return err
	}
	dst := filepath.Join(mountDir, fwName)
	if opts.DryRun || opts.Verbose {
		fmt.Fprintf(os.Stderr, "cp %s %s\n", src, dst)
	}
	if opts.DryRun {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

func flashBMP(opts Options) error {
	port := opts.Port
	if port == "" {
		var err error
		port, err = DiscoverSerialPort()
		if err != nil {
			return fmt.Errorf("flash bmp: %w", err)
		}
	}
	gdbBin := "arm-none-eabi-gdb"
	for _, cand := range append(opts.Spec.GDB, "gdb-multiarch", "gdb") {
		if p, err := exec.LookPath(cand); err == nil {
			gdbBin = p
			break
		}
	}
	args := []string{
		"-nx", "--batch",
		"-ex", "target extended-remote " + port,
		"-ex", "monitor swdp_scan",
		"-ex", "attach 1",
		"-ex", "load",
		"-ex", "detach",
		opts.ELFPath,
	}
	if opts.DryRun || opts.Verbose {
		fmt.Fprintf(os.Stderr, "%s %s\n", gdbBin, strings.Join(args, " "))
	}
	if opts.DryRun {
		return nil
	}
	cmd := exec.Command(gdbBin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// DiscoverSerialPort finds the first likely USB serial device on the host OS.
func DiscoverSerialPort() (string, error) {
	var patterns []string
	switch runtime.GOOS {
	case "darwin":
		patterns = []string{"/dev/cu.usbmodem*", "/dev/cu.usbserial*", "/dev/cu.SLAB_USBtoUART*", "/dev/cu.wchusbserial*"}
	case "linux":
		patterns = []string{"/dev/ttyACM*", "/dev/ttyUSB*"}
	case "windows":
		return "", fmt.Errorf("specify -port COM<N> on Windows")
	}
	for _, pat := range patterns {
		if matches, _ := filepath.Glob(pat); len(matches) > 0 {
			return matches[0], nil
		}
	}
	return "", fmt.Errorf("no USB serial port found (pass -port explicitly)")
}

// Touch1200Bps opens and configures port at 1200 baud to trigger bootloader reset
// on Arduino / RP2040 / nRF52 boards using OS-native CLI tools.
func Touch1200Bps(port string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("stty", "-f", port, "1200").Run()
	case "linux":
		return exec.Command("stty", "-F", port, "1200").Run()
	case "windows":
		return exec.Command("mode", port+":", "BAUD=1200", "PARITY=N", "DATA=8", "STOP=1").Run()
	default:
		return nil
	}
}

func findMSDVolume(names []string) (string, error) {
	if len(names) == 0 {
		return "", fmt.Errorf("flash msd: target has no msd-volume-name configured")
	}
	var roots []string
	switch runtime.GOOS {
	case "darwin":
		roots = []string{"/Volumes"}
	case "linux":
		user := os.Getenv("USER")
		roots = []string{"/media/" + user, "/run/media/" + user, "/mnt"}
	case "windows":
		for ch := 'D'; ch <= 'Z'; ch++ {
			roots = append(roots, fmt.Sprintf("%c:\\", ch))
		}
	}
	for _, r := range roots {
		for _, n := range names {
			cand := filepath.Join(r, n)
			if st, err := os.Stat(cand); err == nil && st.IsDir() {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("flash msd: could not find mounted volume matching %v", names)
}

func splitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			inTok = true
		case ' ', '\t':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}
