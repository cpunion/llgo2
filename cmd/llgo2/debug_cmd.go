package main

import (
	"debug/macho"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/driver/wasmpack"
	"github.com/xgo-dev/llgo2/target"
)

type debugBackend string

const (
	debugBackendAuto     debugBackend = "auto"
	debugBackendLLDB     debugBackend = "lldb"
	debugBackendGDB      debugBackend = "gdb"
	debugBackendWasmtime debugBackend = "wasmtime"
	debugBackendBrowser  debugBackend = "browser"
)

type debugTargetKind uint8

const (
	debugTargetNative debugTargetKind = iota
	debugTargetEmbedded
	debugTargetWASI
	debugTargetBrowser
)

type debugSourceMap struct {
	From string
	To   string
}

type debugSourceMapsFlag []debugSourceMap

func (m *debugSourceMapsFlag) String() string {
	parts := make([]string, 0, len(*m))
	for _, item := range *m {
		parts = append(parts, item.From+"="+item.To)
	}
	return strings.Join(parts, ",")
}

func (m *debugSourceMapsFlag) Set(val string) error {
	from, to, ok := strings.Cut(val, "=")
	if !ok || strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" {
		return fmt.Errorf("invalid -source-map %q: expected FROM=TO", val)
	}
	*m = append(*m, debugSourceMap{From: from, To: to})
	return nil
}

type debugSessionOptions struct {
	backend         debugBackend
	lldb            string
	gdb             string
	wasiHost        string
	remote          string
	server          string
	load            bool
	chrome          string
	browserDevtools bool
	sourceMaps      []debugSourceMap
}

func (o debugSessionOptions) validate() error {
	switch o.backend {
	case debugBackendAuto, debugBackendLLDB, debugBackendGDB, debugBackendWasmtime, debugBackendBrowser:
		return nil
	default:
		return fmt.Errorf("llgo2 debug: unknown backend %q; use auto, lldb, gdb, wasmtime, or browser", o.backend)
	}
}

func splitDebuggerArgs(args []string) (cmdArgs, dbgArgs []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func classifyDebugTarget(spec *target.Spec) debugTargetKind {
	if spec == nil {
		return debugTargetNative
	}
	if spec.IsWasm() {
		if spec.GOOS == "js" || spec.WasmProfile == target.WasmJ32 || spec.WasmProfile == target.WasmJ64 {
			return debugTargetBrowser
		}
		return debugTargetWASI
	}
	if spec.Embedded {
		return debugTargetEmbedded
	}
	return debugTargetNative
}

func selectDebugBackend(requested debugBackend, kind debugTargetKind) (debugBackend, error) {
	if requested != debugBackendAuto {
		switch kind {
		case debugTargetWASI:
			if requested != debugBackendWasmtime {
				return "", errors.New("llgo2 debug: WASI source sessions use -backend=wasmtime with LLDB; select wasmtime/llgo-wasi-debug with -wasi-host or LLGO_WASI_HOST")
			}
		case debugTargetBrowser:
			if requested != debugBackendBrowser {
				return "", fmt.Errorf("llgo2 debug: backend %s cannot debug a browser target; use browser", requested)
			}
		default:
			if requested != debugBackendLLDB && requested != debugBackendGDB {
				return "", fmt.Errorf("llgo2 debug: backend %s cannot debug this target", requested)
			}
		}
		return requested, nil
	}
	switch kind {
	case debugTargetEmbedded:
		return debugBackendGDB, nil
	case debugTargetWASI:
		return debugBackendWasmtime, nil
	case debugTargetBrowser:
		return debugBackendBrowser, nil
	default:
		return debugBackendLLDB, nil
	}
}

func validateDebugBackendOptions(selected debugBackend, spec *target.Spec, opts debugSessionOptions) error {
	if selected == debugBackendWasmtime && (opts.remote != "" || opts.server != "" || opts.load) {
		return errors.New("llgo2 debug: WASI sessions launch a Wasmtime process; -remote, -server and -load apply to native/embedded transports")
	}
	if selected == debugBackendBrowser && (opts.remote != "" || opts.server != "" || opts.load) {
		return errors.New("llgo2 debug: browser sessions use a loopback HTTP server; -remote, -server and -load apply to native/embedded transports")
	}
	if selected != debugBackendBrowser && selected != debugBackendWasmtime && spec != nil && !spec.Embedded && opts.remote == "" {
		if spec.GOOS != runtime.GOOS || spec.GOARCH != runtime.GOARCH {
			return fmt.Errorf("llgo2 debug: cannot launch a %s/%s program on %s/%s without -remote", spec.GOOS, spec.GOARCH, runtime.GOOS, runtime.GOARCH)
		}
	}
	return nil
}

// runDebugCmd implements `llgo2 debug [-backend auto|lldb|gdb|wasmtime|browser] [-target platform] [build flags] [package] [-- debugger arguments...]`.
func runDebugCmd(args []string) {
	if chdir, rem, err := extractPreDirFlag(args); err != nil {
		fatal(err)
	} else if chdir != "" {
		if cerr := os.Chdir(chdir); cerr != nil {
			fatal(cerr)
		}
		args = rem
	}

	cmdArgs, dbgArgs := splitDebuggerArgs(args)

	fs := flag.NewFlagSet("debug", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	backendFlag := fs.String("backend", string(debugBackendAuto), "debug backend: auto, lldb, gdb, wasmtime, or browser")
	lldbPath := fs.String("lldb", "", "path to LLDB (default $LLGO_LLDB or auto-detect)")
	gdbPath := fs.String("gdb", "", "path to GDB (default $LLGO_GDB, target candidates, or auto-detect)")
	wasiHostPath := fs.String("wasi-host", "", "path to Wasmtime or llgo-wasi-debug (default $LLGO_WASI_HOST or PATH)")
	remoteAddr := fs.String("remote", "", "connect to an existing debug server at host:port")
	serverCmd := fs.String("server", "", "debug-server template: {} is artifact, {debug-stdio} for stdio RSP, {debug-port} for TCP")
	loadImg := fs.Bool("load", false, "reset, load image, and halt an existing remote or custom debug server")
	chromePath := fs.String("chrome", "", "path to Chrome/Chromium (default $LLGO_CHROME or auto-detect)")
	browserDevtools := fs.Bool("browser-devtools", true, "open browser DevTools automatically")
	var srcMaps debugSourceMapsFlag
	fs.Var(&srcMaps, "source-map", "map recorded source prefix to local files: FROM=TO (repeatable)")

	// Common build flags accepted by `llgo2 debug`.
	targetName := fs.String("target", "", "target board/platform name or JSON spec path")
	outPath := fs.String("o", "", "output artifact path (defaults to temp file)")
	tagsFlag := fs.String("tags", "", "comma-separated build tags")
	optFlag := fs.String("O", "0", "optimization level (default 0 for debugging)")
	ltoFlag := fs.Bool("lto", false, "enable ThinLTO")
	ldflagsFlag := fs.String("ldflags", "", "linker flags")
	overlayFlag := fs.String("overlay", "", "JSON file with build overlay")
	modFileFlag := fs.String("modfile", "", "alternate go.mod file")
	modModeFlag := fs.String("mod", "", "module download mode")
	forceRebuild := fs.Bool("a", false, "force rebuilding of packages")
	verboseFlag := fs.Bool("v", false, "verbose output")
	debugArtifactFlag := fs.String("debug-artifact", "", "Wasm DWARF packaging: inline or external")

	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: llgo2 debug [-backend auto|lldb|gdb|wasmtime|browser] [-target platform] [build flags] [package] [-- debugger arguments...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(cmdArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	opts := debugSessionOptions{
		backend:         debugBackend(*backendFlag),
		lldb:            *lldbPath,
		gdb:             *gdbPath,
		wasiHost:        *wasiHostPath,
		remote:          *remoteAddr,
		server:          *serverCmd,
		load:            *loadImg,
		chrome:          *chromePath,
		browserDevtools: *browserDevtools,
		sourceMaps:      srcMaps,
	}
	if err := opts.validate(); err != nil {
		fatal(err)
	}
	if *ldflagsFlag != "" {
		if parts, perr := splitQuotedFlags(*ldflagsFlag); perr == nil {
			for _, p := range parts {
				if p == "-w" {
					fatal(errors.New("llgo2 debug: debug information is required; remove -ldflags=-w"))
				}
			}
		}
	}
	if *debugArtifactFlag == "none" {
		fatal(errors.New("llgo2 debug: debug information is required; remove -debug-artifact=none"))
	}
	if *debugArtifactFlag != "" && *debugArtifactFlag != "inline" && *debugArtifactFlag != "external" {
		fatal(fmt.Errorf("llgo2 debug: invalid -debug-artifact=%q (expected inline or external)", *debugArtifactFlag))
	}
	if fs.NArg() > 1 {
		fatal(errors.New("llgo2 debug: exactly one package may be debugged"))
	}
	pkgArg := "."
	if fs.NArg() == 1 {
		pkgArg = fs.Arg(0)
	}

	spec, err := resolveTargetSpec(currentGOOS(), currentGOARCH(), *targetName)
	if err != nil {
		fatal(err)
	}
	if err := target.ApplyArchEnv(spec); err != nil {
		fatal(err)
	}
	if *tagsFlag != "" {
		for _, field := range strings.FieldsFunc(*tagsFlag, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if field != "" {
				spec.BuildTags = append(spec.BuildTags, field)
			}
		}
	}

	kind := classifyDebugTarget(spec)
	selected, err := selectDebugBackend(opts.backend, kind)
	if err != nil {
		fatal(err)
	}
	if err := validateDebugBackendOptions(selected, spec, opts); err != nil {
		fatal(err)
	}

	optLevel := parseOpt(*optFlag)

	// Build artifact with full DWARF debug info enabled.
	artifact := *outPath
	var cleanupArtifact func()
	if artifact == "" {
		tmpDir, err := os.MkdirTemp("", "llgo2-debug-")
		if err != nil {
			fatal(err)
		}
		cleanupArtifact = func() { _ = os.RemoveAll(tmpDir) }
		ext := targetExeSuffix(spec)
		if spec.IsWasm() {
			ext = ".wasm"
		} else if spec.Embedded {
			ext = ".elf"
		}
		artifact = filepath.Join(tmpDir, "program"+ext)
	} else {
		cleanupArtifact = func() {}
		abs, err := filepath.Abs(artifact)
		if err == nil {
			artifact = abs
		}
	}
	defer cleanupArtifact()

	overlayMap, err := loadOverlayFile(*overlayFlag)
	if err != nil {
		fatal(err)
	}
	pkgDir, goFiles, err := resolveDebugPkgDir(pkgArg)
	if err != nil {
		fatal(err)
	}
	bk, err := llvm.New(spec, optLevel, false)
	if err != nil {
		fatal(err)
	}
	defer bk.Close()

	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		EntryFiles: goFiles,
		GOROOT:     resolveGOROOT(),
		Target:     spec,
		Backend:    bk,
		Opts: backend.Options{
			OptLevel:         optLevel,
			EmitObject:       true,
			EnableLTO:        *ltoFlag,
			FunctionSections: spec.Embedded || spec.IsWasm(),
			DebugInfo:        true,
		},
		CacheDir:     resolveCacheDir(),
		Overlay:      overlayMap,
		ModFile:      *modFileFlag,
		ModMode:      *modModeFlag,
		BuildMode:    "exe",
		ForceRebuild: *forceRebuild,
		VerbosePkgs:  *verboseFlag,
		RuntimeC:          findRuntimeC(),
		OutputPath:        artifact,
		DebugArtifactMode: *debugArtifactFlag,
	})
	if err != nil {
		fatal(err)
	}

	if err := runDebugSession(selected, artifact, *ltoFlag, spec, opts, dbgArgs, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fatal(err)
	}
}

func runDebugSession(selected debugBackend, artifact string, lto bool, spec *target.Spec, opts debugSessionOptions, dbgArgs []string, stdin io.Reader, stdout, stderr io.Writer) error {
	switch selected {
	case debugBackendBrowser:
		return runBrowserDebugSession(artifact, opts, dbgArgs, stdout, stderr)
	case debugBackendWasmtime:
		return runWASIDebugSession(artifact, opts, dbgArgs, stdin, stdout, stderr)
	}

	plan, err := makeDebugServerPlan(spec, artifact, opts)
	if err != nil {
		return err
	}
	var srv *debugServer
	if plan != nil && len(plan.command) > 0 {
		srv, err = startDebugServer(*plan)
		if err != nil {
			return err
		}
		defer srv.stop()
		plan.address = srv.address
	}

	extra := append([]string(nil), dbgArgs...)
	if selected == debugBackendLLDB && plan == nil {
		dsymArgs, cleanupDSYM, derr := darwinLTOSymbols(artifact, lto)
		if derr != nil {
			return derr
		}
		defer cleanupDSYM()
		extra = append(dsymArgs, extra...)
	}

	args, err := buildDebuggerArguments(selected, artifact, extra, plan)
	if err != nil {
		return err
	}

	var dbgErr error
	switch selected {
	case debugBackendLLDB:
		dbgErr = runLLDBSession(opts.lldb, args, stdin, stdout, stderr)
	case debugBackendGDB:
		var candidates []string
		if spec != nil {
			candidates = spec.GDB
		}
		dbgErr = runGDBSession(opts.gdb, candidates, args, stdin, stdout, stderr)
	default:
		dbgErr = fmt.Errorf("llgo2 debug: unsupported backend %s", selected)
	}

	if srv != nil {
		select {
		case serr := <-srv.done:
			srv.finished = true
			if serr != nil && dbgErr == nil {
				dbgErr = fmt.Errorf("llgo2 debug: debug server exited: %w", serr)
			}
		default:
		}
		if dbgErr != nil {
			if suffix := srv.logSuffix(); suffix != "" {
				return fmt.Errorf("%w\ndebug server output:%s", dbgErr, suffix)
			}
		}
	}
	return dbgErr
}

// --- Debug Server Plan & RSP Loopback Relay ---

type debugServerPlan struct {
	command []string
	address string
	load    bool
	stdio   bool
	openOCD bool
}

func normalizeRemoteAddress(addr string) string {
	addr = strings.TrimPrefix(addr, "tcp://")
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}

func freeLoopbackTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func expandDebugServerTemplate(tmpl, artifact string, port int) ([]string, error) {
	root := resolveLLGO2RootDir()
	q := func(v string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
	}
	expanded := strings.NewReplacer(
		"{debug-stdio}", "stdio",
		"{debug-port}", strconv.Itoa(port),
		"{root}", q(root),
		"{tmpDir}", q(os.TempDir()),
		"{elf}", q(artifact),
		"{}", q(artifact),
	).Replace(tmpl)
	parts, err := splitQuotedFlags(expanded)
	if err != nil {
		return nil, fmt.Errorf("llgo2 debug: parse debug-server command: %w", err)
	}
	if len(parts) == 0 {
		return nil, errors.New("llgo2 debug: debug-server command is empty")
	}
	return parts, nil
}

func makeDebugServerPlan(spec *target.Spec, artifact string, opts debugSessionOptions) (*debugServerPlan, error) {
	isEmbedded := spec != nil && spec.Embedded
	if !isEmbedded {
		if opts.server != "" {
			return nil, errors.New("llgo2 debug: -server requires -target")
		}
		if opts.remote == "" {
			if opts.load {
				return nil, errors.New("llgo2 debug: -load requires a remote debug server")
			}
			return nil, nil
		}
		return &debugServerPlan{address: normalizeRemoteAddress(opts.remote), load: opts.load}, nil
	}
	if opts.remote != "" {
		if opts.server != "" {
			return nil, errors.New("llgo2 debug: -remote and -server are mutually exclusive")
		}
		return &debugServerPlan{address: normalizeRemoteAddress(opts.remote), load: opts.load}, nil
	}
	serverTmpl := opts.server
	if serverTmpl == "" {
		serverTmpl = spec.DebugServer
	}
	if serverTmpl != "" {
		stdio := strings.Contains(serverTmpl, "{debug-stdio}")
		port := 0
		if !stdio {
			var err error
			port, err = freeLoopbackTCPPort()
			if err != nil {
				return nil, fmt.Errorf("llgo2 debug: allocate debug-server port: %w", err)
			}
		}
		cmd, err := expandDebugServerTemplate(serverTmpl, artifact, port)
		if err != nil {
			return nil, err
		}
		return &debugServerPlan{
			command: cmd,
			address: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			load:    opts.load,
			stdio:   stdio,
		}, nil
	}
	if spec.OpenOCDInterface == "" && spec.OpenOCDTarget == "" {
		return nil, fmt.Errorf("llgo2 debug: target %q has no debug server; use -remote or -server", spec.Triple)
	}
	cmd := []string{"openocd", "-c", "gdb_port pipe", "-c", "tcl_port disabled", "-c", "telnet_port disabled"}
	if spec.OpenOCDInterface != "" {
		cmd = append(cmd, "-f", "interface/"+spec.OpenOCDInterface+".cfg")
	}
	if spec.OpenOCDTransport != "" {
		cmd = append(cmd, "-c", "transport select "+spec.OpenOCDTransport)
	}
	if spec.OpenOCDTarget != "" {
		cmd = append(cmd, "-f", "target/"+spec.OpenOCDTarget+".cfg")
	}
	for _, oc := range spec.OpenOCDCommands {
		if oc != "" {
			cmd = append(cmd, "-c", oc)
		}
	}
	return &debugServerPlan{
		command: cmd,
		load:    true,
		stdio:   true,
		openOCD: true,
	}, nil
}

func buildDebuggerArguments(selected debugBackend, artifact string, extra []string, plan *debugServerPlan) ([]string, error) {
	if plan == nil {
		return append([]string{artifact}, extra...), nil
	}
	if plan.address == "" {
		return nil, errors.New("llgo2 debug: remote debug-server address is empty")
	}
	switch selected {
	case debugBackendGDB:
		args := []string{"--quiet", artifact}
		remoteCmd := "target remote " + plan.address
		if plan.load {
			remoteCmd = "target extended-remote " + plan.address
		}
		args = append(args, "-ex", remoteCmd)
		if plan.load {
			args = append(args, "-ex", "monitor reset halt", "-ex", "load", "-ex", "monitor reset halt")
		}
		return append(args, extra...), nil
	case debugBackendLLDB:
		args := []string{artifact, "-o", "gdb-remote " + plan.address}
		loadCmd := "target modules load --file " + quoteLLDBArg(artifact) + " --slide 0"
		if plan.load {
			args = append(args, "-o", "process plugin packet monitor reset halt")
			loadCmd += " --load"
		}
		args = append(args, "-o", loadCmd)
		if plan.load {
			args = append(args, "-o", "process plugin packet monitor reset halt")
		}
		return append(args, extra...), nil
	default:
		return nil, fmt.Errorf("llgo2 debug: backend %s does not use GDB Remote", selected)
	}
}

type debugRelay struct {
	listener net.Listener
	input    io.WriteCloser
	output   io.ReadCloser
	mu       sync.Mutex
	client   net.Conn
	closed   bool
	done     chan struct{}
}

func newDebugRelay() (*debugRelay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &debugRelay{listener: ln, done: make(chan struct{})}, nil
}

func (r *debugRelay) serve() {
	defer close(r.done)
	client, err := r.listener.Accept()
	if err != nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = client.Close()
		return
	}
	r.client = client
	r.mu.Unlock()
	defer r.close()

	finished := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(r.input, client); finished <- struct{}{} }()
	go func() { _, _ = io.Copy(client, r.output); finished <- struct{}{} }()
	<-finished
	r.close()
	<-finished
}

func (r *debugRelay) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	_ = r.listener.Close()
	if r.client != nil {
		_ = r.client.Close()
	}
	if r.input != nil {
		_ = r.input.Close()
	}
	if r.output != nil {
		_ = r.output.Close()
	}
}

type debugServer struct {
	cmd      *exec.Cmd
	done     <-chan error
	finished bool
	logFile  *os.File
	logPath  string
	address  string
	relay    *debugRelay
}

func startDebugServer(plan debugServerPlan) (_ *debugServer, err error) {
	if len(plan.command) == 0 {
		return nil, nil
	}
	logFile, err := os.CreateTemp("", "llgo2-debug-server-*.log")
	if err != nil {
		return nil, fmt.Errorf("llgo2 debug: create server log: %w", err)
	}
	srv := &debugServer{logFile: logFile, logPath: logFile.Name()}
	defer func() {
		if err != nil {
			srv.stop()
		}
	}()

	relay, err := newDebugRelay()
	if err != nil {
		return nil, fmt.Errorf("llgo2 debug: listen for debugger: %w", err)
	}
	srv.relay = relay
	srv.address = relay.listener.Addr().String()

	args := append([]string(nil), plan.command[1:]...)
	if plan.openOCD {
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, `[`, `\[`, `]`, `\]`).Replace(filepath.ToSlash(logFile.Name()))
		args = append([]string{"-c", `log_output "` + escaped + `"`}, args...)
	}
	cmd := exec.Command(plan.command[0], args...)
	srv.cmd = cmd
	cmd.Stderr = logFile
	if plan.stdio {
		if relay.input, err = cmd.StdinPipe(); err != nil {
			return nil, err
		}
		if relay.output, err = cmd.StdoutPipe(); err != nil {
			return nil, err
		}
	} else {
		cmd.Stdout = logFile
	}
	if err = cmd.Start(); err != nil {
		return nil, fmt.Errorf("llgo2 debug: start debug server %q: %w", plan.command[0], err)
	}
	done := make(chan error, 1)
	srv.done = done
	go func() { done <- cmd.Wait() }()

	if !plan.stdio {
		conn, cerr := srv.connect(plan.address, 10*time.Second)
		if cerr != nil {
			return nil, cerr
		}
		relay.input, relay.output = conn, conn
	}
	go relay.serve()
	return srv, nil
}

func (s *debugServer) connect(address string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-s.done:
			s.finished = true
			return nil, fmt.Errorf("llgo2 debug: debug server exited before listening at %s: %v%s", address, err, s.logSuffix())
		default:
		}
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			return conn, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil, fmt.Errorf("llgo2 debug: timed out waiting for debug server at %s%s", address, s.logSuffix())
}

func (s *debugServer) stop() {
	if s == nil {
		return
	}
	s.relay.close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	if !s.finished && s.done != nil {
		select {
		case <-s.done:
			s.finished = true
		case <-time.After(2 * time.Second):
		}
	}
	if s.logFile != nil {
		_ = s.logFile.Close()
	}
	if s.logPath != "" {
		_ = os.Remove(s.logPath)
	}
}

func (s *debugServer) logSuffix() string {
	if s.logFile != nil {
		_ = s.logFile.Sync()
	}
	data, err := os.ReadFile(s.logPath)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return ""
	}
	return "\n" + strings.TrimSpace(string(data))
}

// --- Darwin LTO dsymutil helper ---

func darwinLTOSymbols(artifact string, enabled bool) ([]string, func(), error) {
	cleanup := func() {}
	if runtime.GOOS != "darwin" || !enabled {
		return nil, cleanup, nil
	}
	img, err := macho.Open(artifact)
	if err != nil {
		return nil, cleanup, fmt.Errorf("llgo2 debug: read Darwin LTO debug map: %w", err)
	}
	defer img.Close()
	hasMap := false
	if img.Symtab != nil {
		for _, sym := range img.Symtab.Syms {
			if sym.Type == 0x66 { // N_OSO
				hasMap = true
				break
			}
		}
	}
	if !hasMap {
		return nil, cleanup, nil
	}
	dir, err := os.MkdirTemp("", "llgo2-debug-dsym-")
	if err != nil {
		return nil, cleanup, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	dsym := filepath.Join(dir, "program.dSYM")
	if out, err := exec.Command("dsymutil", artifact, "-o", dsym).CombinedOutput(); err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("llgo2 debug: dsymutil failed: %w\n%s", err, string(out))
	}
	return []string{"-o", "target symbols add " + quoteLLDBArg(dsym)}, cleanup, nil
}

// --- WASI Wasmtime + LLDB Session ---

func findWASIHost(configured string) (string, error) {
	if configured != "" {
		return exec.LookPath(configured)
	}
	if envHost := os.Getenv("LLGO_WASI_HOST"); envHost != "" {
		return exec.LookPath(envHost)
	}
	for _, cand := range []string{"llgo-wasi-debug", "wasmtime"} {
		if p, err := exec.LookPath(cand); err == nil {
			return p, nil
		}
	}
	return "", errors.New("llgo2 debug: wasmtime or llgo-wasi-debug not found in PATH; install wasmtime or set -wasi-host / LLGO_WASI_HOST")
}

func resolveWASIDebugModule(artifact string) (string, error) {
	raw, err := os.ReadFile(artifact)
	if err != nil {
		return "", fmt.Errorf("llgo2 debug: read WASI artifact %q: %w", artifact, err)
	}
	extURL, ok, err := wasmpack.ExternalDebugURL(raw)
	if err != nil {
		return "", fmt.Errorf("llgo2 debug: parse WASI artifact %q: %w", artifact, err)
	}
	if !ok || extURL == "" {
		return artifact, nil
	}
	debugPath := extURL
	if !filepath.IsAbs(debugPath) {
		debugPath = filepath.Join(filepath.Dir(artifact), debugPath)
	}
	debugBytes, err := os.ReadFile(debugPath)
	if err != nil {
		return "", fmt.Errorf("llgo2 debug: read external WASI debug module %q: %w", debugPath, err)
	}
	if err := wasmpack.VerifyExternalDebug(raw, debugBytes); err != nil {
		return "", fmt.Errorf("llgo2 debug: %w", err)
	}
	return debugPath, nil
}

func runWASIDebugSession(artifact string, opts debugSessionOptions, dbgArgs []string, stdin io.Reader, stdout, stderr io.Writer) error {
	host, err := findWASIHost(opts.wasiHost)
	if err != nil {
		return err
	}
	modulePath, err := resolveWASIDebugModule(artifact)
	if err != nil {
		return err
	}
	args := []string{"-O", "settings set plugin.jit-loader.gdb.enable on"}
	args = append(args, dbgArgs...)
	if strings.Contains(strings.ToLower(filepath.Base(host)), "wasmtime") {
		args = append(args, "--", host, "run", "-D", "debug-info", "-O", "opt-level=0", modulePath)
	} else {
		args = append(args, "--", host, modulePath)
	}
	return runLLDBSession(opts.lldb, args, stdin, stdout, stderr)
}

// --- Browser Wasm DevTools Loopback Session ---

func findChromeBinary(configured string) (string, error) {
	if configured != "" {
		return exec.LookPath(configured)
	}
	if envChrome := os.Getenv("LLGO_CHROME"); envChrome != "" {
		return exec.LookPath(envChrome)
	}
	candidates := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"google-chrome",
		"chromium",
		"chromium-browser",
		"chrome",
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			return p, nil
		}
	}
	return "", errors.New("llgo2 debug: Chrome/Chromium not found; install Chrome or set -chrome / LLGO_CHROME")
}

type browserDebugBundle struct {
	deployedWasm []byte
	debugWasm    []byte
	sourceMap    []byte
	srcByURL     map[string]string
}

func prepareBrowserDebugBundle(wasmPath string, opts debugSessionOptions) (*browserDebugBundle, error) {
	raw, err := os.ReadFile(wasmPath)
	if err != nil {
		return nil, fmt.Errorf("llgo2 debug: read Wasm artifact %q: %w", wasmPath, err)
	}
	fullMod := raw
	if extURL, ok, err := wasmpack.ExternalDebugURL(raw); err == nil && ok && extURL != "" {
		debugPath := extURL
		if !filepath.IsAbs(debugPath) {
			debugPath = filepath.Join(filepath.Dir(wasmPath), debugPath)
		}
		if extBytes, rerr := os.ReadFile(debugPath); rerr == nil {
			if verr := wasmpack.VerifyExternalDebug(raw, extBytes); verr != nil {
				return nil, fmt.Errorf("llgo2 debug: %w", verr)
			}
			fullMod = extBytes
		}
	}

	b := &browserDebugBundle{
		deployedWasm: raw,
		debugWasm:    fullMod,
		srcByURL:     make(map[string]string),
	}

	// Externalize DWARF into /program.debug.wasm for fast browser load + Chrome DWARF extension.
	if hasDWARF, _ := wasmpack.HasDWARF(fullMod); hasDWARF {
		if dep, dbg, err := wasmpack.ExternalizeDWARF(fullMod, "/program.debug.wasm"); err == nil {
			b.deployedWasm = dep
			b.debugWasm = dbg
		}
		pathMaps := make([]wasmpack.PathMapping, 0, len(opts.sourceMaps))
		for _, m := range opts.sourceMaps {
			pathMaps = append(pathMaps, wasmpack.PathMapping{From: m.From, To: m.To})
		}
		// Generate WebAssembly Source Map v3 directly from DWARF .debug_line (zero browser extension required).
		nextID := 0
		seenLocal := make(map[string]string)
		smJSON, _, err := wasmpack.GenerateSourceMapV3(fullMod, "program.wasm", pathMaps, func(localPath string) string {
			if u, ok := seenLocal[localPath]; ok {
				return u
			}
			u := fmt.Sprintf("/src/%d/%s", nextID, filepath.Base(localPath))
			nextID++
			seenLocal[localPath] = u
			b.srcByURL[u] = localPath
			return u
		})
		if err == nil && len(smJSON) > 0 {
			b.sourceMap = smJSON
			if attached, aerr := wasmpack.AttachSourceMapURL(b.deployedWasm, "/program.wasm.map"); aerr == nil {
				b.deployedWasm = attached
			}
		}
	}
	return b, nil
}

func buildBrowserDebugMux(bundle *browserDebugBundle) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/program.wasm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/wasm")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bundle.deployedWasm)
	})
	mux.HandleFunc("/program.debug.wasm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/wasm")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bundle.debugWasm)
	})
	mux.HandleFunc("/program.wasm.map", func(w http.ResponseWriter, r *http.Request) {
		if len(bundle.sourceMap) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bundle.sourceMap)
	})
	mux.HandleFunc("/src/", func(w http.ResponseWriter, r *http.Request) {
		localPath, ok := bundle.srcByURL[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(localPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head><meta charset="utf-8"><title>LLGo2 Browser Debug</title></head><body><h3>LLGo2 WebAssembly Debugger</h3><pre id="out">Loading /program.wasm...</pre><script>
(async () => {
  const out = document.getElementById("out");
  const decoder = new TextDecoder();
  const log = (s) => { out.textContent += s; console.log(s); };
  const resp = await fetch("/program.wasm");
  const bytes = await resp.arrayBuffer();
  out.textContent = "Loaded /program.wasm (" + bytes.byteLength + " bytes, SourceMap v3 + external DWARF ready)\n";
  let mem = null;
  const imports = {
    gojs: {
      write(ptr, len) { if (mem) log(decoder.decode(new Uint8Array(mem.buffer, ptr, len))); },
      now_ns() { return BigInt(Math.floor(performance.now() * 1e6)); },
      exit(code) { log("\n[exit " + code + "]\n"); },
      random(ptr, len) { if (mem) crypto.getRandomValues(new Uint8Array(mem.buffer, ptr, len)); },
    },
    wasi_snapshot_preview1: {
      fd_write(fd, iovs, iovsLen, nwritten) {
        if (!mem) return 0;
        const dv = new DataView(mem.buffer);
        let total = 0;
        for (let i = 0; i < iovsLen; i++) {
          const p = dv.getUint32(iovs + i * 8, true);
          const l = dv.getUint32(iovs + i * 8 + 4, true);
          log(decoder.decode(new Uint8Array(mem.buffer, p, l)));
          total += l;
        }
        dv.setUint32(nwritten, total, true);
        return 0;
      },
      proc_exit(code) { log("\n[wasi exit " + code + "]\n"); throw new Error("WASI exit " + code); },
      clock_time_get(_id, _prec, outPtr) { if (mem) new DataView(mem.buffer).setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true); return 0; },
      random_get(ptr, len) { if (mem) crypto.getRandomValues(new Uint8Array(mem.buffer, ptr, len)); return 0; },
      args_sizes_get(c, s) { if (mem) { const dv = new DataView(mem.buffer); dv.setUint32(c, 0, true); dv.setUint32(s, 0, true); } return 0; },
      args_get() { return 0; },
      environ_sizes_get(c, s) { if (mem) { const dv = new DataView(mem.buffer); dv.setUint32(c, 0, true); dv.setUint32(s, 0, true); } return 0; },
      environ_get() { return 0; },
      fd_read() { return 0; },
      fd_close() { return 0; },
      path_open() { return 8; },
    },
  };
  try {
    const inst = await WebAssembly.instantiate(bytes, imports);
    mem = inst.instance.exports.memory || null;
    window.llgo2Wasm = inst.instance;
    if (typeof inst.instance.exports._start === "function") {
      inst.instance.exports._start();
    }
  } catch (err) {
    log("\n[runtime] " + err + "\n");
  }
})();
</script></body></html>`)
	})
	return mux
}

func runBrowserDebugSession(artifact string, opts debugSessionOptions, chromeArgs []string, stdout, stderr io.Writer) error {
	chromeBin, err := findChromeBinary(opts.chrome)
	if err != nil {
		return err
	}
	wasmPath := artifact
	if ext := filepath.Ext(artifact); ext == ".js" || ext == ".mjs" || ext == ".html" {
		wasmPath = strings.TrimSuffix(artifact, ext) + ".wasm"
	}
	bundle, err := prepareBrowserDebugBundle(wasmPath, opts)
	if err != nil {
		return err
	}
	mux := buildBrowserDebugMux(bundle)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	url := "http://" + ln.Addr().String() + "/"
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Fprintf(stdout, "llgo2 debug: serving %s (SourceMap v3 + external DWARF, %d source files) at %s\n", wasmPath, len(bundle.srcByURL), url)
	args := make([]string, 0, len(chromeArgs)+3)
	if opts.browserDevtools {
		args = append(args, "--auto-open-devtools-for-tabs")
	}
	args = append(args, chromeArgs...)
	args = append(args, url)
	cmd := exec.Command(chromeBin, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

func resolveDebugPkgDir(pkgArg string) (string, []string, error) {
	if pkgArg == "" || pkgArg == "." {
		wd, err := os.Getwd()
		return wd, nil, err
	}
	if strings.HasSuffix(pkgArg, ".go") {
		abs, err := filepath.Abs(pkgArg)
		if err != nil {
			return "", nil, err
		}
		return filepath.Dir(abs), []string{abs}, nil
	}
	if st, err := os.Stat(pkgArg); err == nil && st.IsDir() {
		abs, err := filepath.Abs(pkgArg)
		return abs, nil, err
	}
	return pkgArg, nil, nil
}
