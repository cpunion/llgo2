package main

import (
	"bufio"
	"debug/dwarf"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/driver/flash"
)

// runMonitorCmd implements `llgo2 monitor [-target name] [-port dev] [-baudrate 115200] [executable]`.
// Works without `go` in PATH and symbolizes `panic: ... at 0x<hex>:` addresses using
// DWARF `.debug_line` when an executable path is supplied.
func runMonitorCmd(args []string) {
	fs := flag.NewFlagSet("monitor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	targetName := fs.String("target", "", "target board name or JSON file")
	port := fs.String("port", "", "serial device path (e.g. /dev/cu.usbmodem1101, /dev/ttyUSB0, COM3)")
	baudrate := fs.Int("baudrate", 115200, "serial baud rate")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return
		}
		fatal(err)
	}
	_ = targetName

	var sym *dwarfAddrResolver
	if fs.NArg() > 0 {
		sym, _ = loadDwarfAddrResolver(fs.Arg(0))
	}

	dev := strings.TrimSpace(*port)
	if dev == "" {
		var err error
		dev, err = flash.DiscoverSerialPort()
		if err != nil {
			fatal(fmt.Errorf("monitor: %w", err))
		}
	}
	if err := configureSerialPort(dev, *baudrate); err != nil {
		fmt.Fprintf(os.Stderr, "llgo2 monitor: warning: configure %s @ %d baud: %v\n", dev, *baudrate, err)
	}
	f, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		fatal(fmt.Errorf("monitor: open %s: %w", dev, err))
	}
	defer f.Close()

	fmt.Fprintf(os.Stderr, "Connected to %s at %d baud (Ctrl-C to exit)\n", dev, *baudrate)
	go func() {
		_, _ = io.Copy(f, os.Stdin)
	}()

	rePanicAddr := regexp.MustCompile(`0x([0-9a-fA-F]{4,16})`)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		fmt.Println(line)
		if sym != nil && (strings.Contains(line, "panic:") || strings.Contains(line, " at 0x")) {
			for _, m := range rePanicAddr.FindAllStringSubmatch(line, -1) {
				if addr, perr := strconv.ParseUint(m[1], 16, 64); perr == nil {
					if loc := sym.Resolve(addr); loc != "" {
						fmt.Printf("  -> %s\n", loc)
					}
				}
			}
		}
	}
}

func configureSerialPort(dev string, baud int) error {
	b := strconv.Itoa(baud)
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("stty", "-f", dev, b, "raw", "-echo").Run()
	case "linux":
		return exec.Command("stty", "-F", dev, b, "raw", "-echo").Run()
	case "windows":
		return exec.Command("mode", dev+":", "BAUD="+b, "PARITY=N", "DATA=8", "STOP=1").Run()
	default:
		return nil
	}
}

type dwarfAddrResolver struct {
	dw *dwarf.Data
}

func loadDwarfAddrResolver(path string) (*dwarfAddrResolver, error) {
	if f, err := elf.Open(path); err == nil {
		defer f.Close()
		if dw, err := f.DWARF(); err == nil {
			return &dwarfAddrResolver{dw: dw}, nil
		}
	}
	if f, err := macho.Open(path); err == nil {
		defer f.Close()
		if dw, err := f.DWARF(); err == nil {
			return &dwarfAddrResolver{dw: dw}, nil
		}
	}
	if f, err := pe.Open(path); err == nil {
		defer f.Close()
		if dw, err := f.DWARF(); err == nil {
			return &dwarfAddrResolver{dw: dw}, nil
		}
	}
	return nil, fmt.Errorf("no DWARF info in %s", path)
}

func (r *dwarfAddrResolver) Resolve(addr uint64) string {
	if r == nil || r.dw == nil {
		return ""
	}
	rd := r.dw.Reader()
	for {
		ent, err := rd.Next()
		if err != nil || ent == nil {
			break
		}
		if ent.Tag != dwarf.TagCompileUnit {
			continue
		}
		lr, err := r.dw.LineReader(ent)
		if err != nil || lr == nil {
			continue
		}
		var le dwarf.LineEntry
		if err := lr.SeekPC(addr, &le); err == nil && le.File != nil && le.Line > 0 {
			return fmt.Sprintf("%s:%d", le.File.Name, le.Line)
		}
	}
	return ""
}
