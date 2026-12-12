package main

import (
	"bufio"
	"bytes"
	"debug/dwarf"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/driver/wasmpack"
)

// runBugCmd implements `llgo2 bug [-n] [-C dir]`.
func runBugCmd(args []string) {
	if chdir, rem, err := extractPreDirFlag(args); err != nil {
		fatal(err)
	} else if chdir != "" {
		if cerr := os.Chdir(chdir); cerr != nil {
			fatal(cerr)
		}
		args = rem
	}
	fs := flag.NewFlagSet("bug", flag.ExitOnError)
	dryRun := fs.Bool("n", false, "print the bug report to stdout without opening a browser")
	_ = fs.Parse(args)

	goVer := "unknown"
	if goBin, err := findRealGoTool(); err == nil {
		if out, err := exec.Command(goBin, "version").Output(); err == nil {
			goVer = strings.TrimSpace(string(out))
		}
	}
	llvmVer := detectLLVMVersion()
	body := fmt.Sprintf(`### LLGo2 Version
%s

### Go Version
%s

### LLVM Version
%s

### Environment
GOOS=%s
GOARCH=%s
LLGO2_ROOT=%s

### What did you do?
<!-- Provide a minimal reproduction snippet or command. -->

### What did you expect to see?

### What did you see instead?
`, formatLLGo2Version(), goVer, llvmVer, currentGOOS(), currentGOARCH(), resolveLLGO2RootDir())

	if *dryRun {
		fmt.Print(body)
		return
	}
	issueURL := "https://github.com/goplus/llgo/issues/new?body=" + url.QueryEscape(body)
	if err := openBrowserURL(issueURL); err != nil {
		fmt.Printf("Please file a new issue at:\n%s\n\n%s", issueURL, body)
	}
}

func openBrowserURL(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}

func detectLLVMVersion() string {
	for _, tool := range []string{"llvm-config", "clang"} {
		if p, err := exec.LookPath(tool); err == nil {
			if out, err := exec.Command(p, "--version").Output(); err == nil {
				line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
				if line != "" {
					return line
				}
			}
		}
	}
	return "llvm-22"
}

func currentGOOS() string {
	if v := os.Getenv("GOOS"); v != "" {
		return v
	}
	return runtime.GOOS
}

func currentGOARCH() string {
	if v := os.Getenv("GOARCH"); v != "" {
		return v
	}
	return runtime.GOARCH
}

// Build-time version metadata injected via -ldflags:
//
//	-X main.llgo2Version=v0.1.0 -X main.llgo2Commit=<short-sha>
var (
	llgo2Version = "dev"
	llgo2Commit  = ""
)

func formatLLGo2Version() string {
	ver := strings.TrimSpace(llgo2Version)
	if ver == "" || ver == "dev" {
		if info, ok := debug.ReadBuildInfo(); ok && info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
			ver = info.Main.Version
		}
	}
	extra := "llvm-22"
	if ver != "" && ver != "dev" {
		extra = ver + ", llvm-22"
	}
	if c := strings.TrimSpace(llgo2Commit); c != "" {
		extra += ", " + c
	}
	return fmt.Sprintf("llgo2 version go1.27 %s/%s (%s)", currentGOOS(), currentGOARCH(), extra)
}

// runVersionCmd implements `llgo2 version [-C dir] [-m] [-v] [-json] [file...]`.
func runVersionCmd(args []string) {
	if chdir, rem, err := extractPreDirFlag(args); err != nil {
		fatal(err)
	} else if chdir != "" {
		if cerr := os.Chdir(chdir); cerr != nil {
			fatal(cerr)
		}
		args = rem
	}
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	mFlag := fs.Bool("m", false, "print module information of binary")
	vFlag := fs.Bool("v", false, "report unrecognized files")
	jsonFlag := fs.Bool("json", false, "output version information as JSON")
	_ = fs.Parse(args)
	// Matching LLGo: `-m`, `-json`, or binary file operands delegate to `go version`,
	// while bare `llgo2 version` and `llgo2 version -v` print the LLGo2 compiler version.
	if *mFlag || *jsonFlag || fs.NArg() > 0 {
		runGoPassthrough("version", args)
		return
	}
	_ = vFlag
	fmt.Println(formatLLGo2Version())
}

// runEnvCmd implements `llgo2 env [-json] [-changed] [-w] [-u] [-target name] [var...]`.
func runEnvCmd(args []string) {
	if chdir, rem, err := extractPreDirFlag(args); err != nil {
		fatal(err)
	} else if chdir != "" {
		if cerr := os.Chdir(chdir); cerr != nil {
			fatal(cerr)
		}
		args = rem
	}
	fs := flag.NewFlagSet("env", flag.ExitOnError)
	jsonFlag := fs.Bool("json", false, "output environment variables as JSON")
	changedFlag := fs.Bool("changed", false, "print only settings that differ from defaults")
	wFlag := fs.Bool("w", false, "write default environment settings")
	uFlag := fs.Bool("u", false, "unset default environment settings")
	targetFlag := fs.String("target", "", "inspect computed target variables (LLGO_TARGET_*)")
	_ = fs.Parse(args)

	if *wFlag || *uFlag {
		for _, a := range fs.Args() {
			key := a
			if eq := strings.IndexByte(a, '='); eq >= 0 {
				key = a[:eq]
			}
			if strings.HasPrefix(key, "LLGO_") || strings.HasPrefix(key, "LLGO2_") {
				fatal(fmt.Errorf("env: %s is read-only and cannot be modified with -w/-u", key))
			}
		}
		runGoPassthrough("env", args)
		return
	}

	envMap := collectLLGO2EnvMap()
	if *targetFlag != "" {
		spec, err := resolveTargetSpec(currentGOOS(), currentGOARCH(), *targetFlag)
		if err != nil {
			fatal(err)
		}
		envMap["LLGO_TARGET"] = *targetFlag
		envMap["LLGO_TARGET_GOOS"] = spec.GOOS
		envMap["LLGO_TARGET_GOARCH"] = spec.GOARCH
		envMap["LLGO_TARGET_WASM_PROFILE"] = spec.WasmProfile.String()
		envMap["LLGO_TARGET_WASM_PROVIDER"] = spec.WasmProvider
		envMap["LLGO_TARGET_LLVM_TARGET"] = spec.Triple
		envMap["LLGO_TARGET_CPU"] = spec.CPU
		envMap["LLGO_TARGET_FEATURES"] = spec.Features
		envMap["LLGO_TARGET_BUILD_TAGS"] = strings.Join(spec.BuildTags, ",")
		envMap["LLGO_TARGET_LINKER"] = spec.Linker
		envMap["LLGO_TARGET_LINKER_SCRIPT"] = spec.LinkerScript
		envMap["LLGO_TARGET_LIBC"] = spec.LibC
		envMap["LLGO_TARGET_RTLIB"] = spec.RTLib
		envMap["LLGO_TARGET_CFLAGS"] = strings.Join(spec.CFlags, " ")
		envMap["LLGO_TARGET_LDFLAGS"] = strings.Join(spec.LDFlags, " ")
		envMap["LLGO_TARGET_EXTRA_FILES"] = strings.Join(spec.ExtraFiles, ",")
		envMap["LLGO_TARGET_EMULATOR"] = spec.Emulator
		envMap["LLGO_TARGET_GDB"] = strings.Join(spec.GDB, ",")
		envMap["LLGO_TARGET_FLASH_METHOD"] = spec.FlashMethod
		envMap["LLGO_TARGET_FLASH_COMMAND"] = spec.FlashCommand
		envMap["LLGO_TARGET_SERIAL"] = spec.Serial
		envMap["LLGO_TARGET_SERIAL_PORTS"] = strings.Join(spec.SerialPorts, ",")
		envMap["LLGO_TARGET_BINARY_FORMAT"] = spec.BinaryFormat
		envMap["LLGO_TARGET_UF2_FAMILY_ID"] = spec.UF2FamilyID
		envMap["LLGO_TARGET_STACK_SIZE"] = strconv.FormatInt(spec.StackSize, 10)
		if spec.Linker != "" {
			if p, err := exec.LookPath(spec.Linker); err == nil {
				envMap["LLGO_TARGET_LINKER_PATH"] = p
			}
		}
		if spec.Emulator != "" {
			if parts, err := splitQuotedFlags(spec.Emulator); err == nil && len(parts) > 0 {
				if p, err := exec.LookPath(parts[0]); err == nil {
					envMap["LLGO_TARGET_EMULATOR_PATH"] = p
				}
			}
		}
		for _, g := range spec.GDB {
			if p, err := exec.LookPath(g); err == nil {
				envMap["LLGO_TARGET_GDB_PATH"] = p
				break
			}
		}
		if spec.FlashCommand != "" {
			if parts, err := splitQuotedFlags(spec.FlashCommand); err == nil && len(parts) > 0 {
				envMap["LLGO_TARGET_FLASH_TOOL"] = parts[0]
			}
		}
		if spec.GOOS != "" {
			envMap["GOOS"] = spec.GOOS
		}
		if spec.GOARCH != "" {
			envMap["GOARCH"] = spec.GOARCH
		}
	}

	if *changedFlag && *targetFlag == "" && fs.NArg() == 0 {
		runGoPassthrough("env", args)
		return
	}

	if fs.NArg() == 0 && !*jsonFlag {
		keys := make([]string, 0, len(envMap))
		for k := range envMap {
			if strings.HasPrefix(k, "LLGO_") || strings.HasPrefix(k, "LLGO2_") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s=%q\n", k, envMap[k])
		}
		if *targetFlag == "" {
			runGoPassthrough("env", nil)
		}
		return
	}

	if *jsonFlag {
		if fs.NArg() == 0 {
			data, _ := json.MarshalIndent(envMap, "", "\t")
			fmt.Println(string(data))
			return
		}
		sub := make(map[string]string, fs.NArg())
		for _, k := range fs.Args() {
			sub[k] = lookupEnvVar(envMap, k)
		}
		data, _ := json.MarshalIndent(sub, "", "\t")
		fmt.Println(string(data))
		return
	}
	for _, k := range fs.Args() {
		fmt.Println(lookupEnvVar(envMap, k))
	}
}

// runCleanCmd implements `llgo2 clean [-C dir] [-v] [-tags ...] [-cache] [-testcache] [-modcache] [-i] [-n] [-x] [-r] [packages]`.
func runCleanCmd(args []string) {
	if chdir, rem, err := extractPreDirFlag(args); err != nil {
		fatal(err)
	} else if chdir != "" {
		if cerr := os.Chdir(chdir); cerr != nil {
			fatal(cerr)
		}
		args = rem
	}
	fs := flag.NewFlagSet("clean", flag.ExitOnError)
	cacheFlag := fs.Bool("cache", false, "remove the entire llgo2 build cache")
	testCacheFlag := fs.Bool("testcache", false, "expire all cached test results")
	modCacheFlag := fs.Bool("modcache", false, "remove the entire module download cache")
	_ = fs.Bool("i", false, "remove installed archive/binary")
	nFlag := fs.Bool("n", false, "print clean commands without running them")
	xFlag := fs.Bool("x", false, "print clean commands as they run")
	vFlag := fs.Bool("v", false, "print package names as they are cleaned")
	_ = fs.String("tags", "", "build tags")
	_ = fs.Bool("r", false, "apply recursively")
	_ = fs.Parse(args)

	if *modCacheFlag {
		runGoPassthrough("clean", args)
		return
	}
	cdir := resolveCacheDir()
	if *cacheFlag && cdir != "" {
		if *nFlag || *xFlag {
			fmt.Printf("rm -rf %s\n", cdir)
		}
		if !*nFlag {
			if err := os.RemoveAll(cdir); err != nil {
				fatal(err)
			}
		}
		return
	}
	if *testCacheFlag && cdir != "" {
		tdir := filepath.Join(cdir, "test")
		if *nFlag || *xFlag {
			fmt.Printf("rm -rf %s\n", tdir)
		}
		if !*nFlag {
			_ = os.RemoveAll(tdir)
		}
		return
	}
	wd, _ := os.Getwd()
	var targets []string
	if fs.NArg() > 0 {
		for _, a := range fs.Args() {
			p := a
			if !filepath.IsAbs(p) {
				p = filepath.Join(wd, p)
			}
			if _, err := os.Stat(p); err != nil {
				fatal(fmt.Errorf("clean %s: %w", a, err))
			}
			if *vFlag {
				fmt.Fprintln(os.Stderr, a)
			}
			targets = append(targets, filepath.Join(wd, filepath.Base(a)))
		}
	} else {
		targets = []string{filepath.Join(wd, "a.out"), filepath.Join(wd, filepath.Base(wd))}
	}
	for _, tp := range targets {
		if st, err := os.Stat(tp); err == nil && !st.IsDir() {
			if *nFlag || *xFlag {
				fmt.Printf("rm -f %s\n", tp)
			}
			if !*nFlag {
				_ = os.Remove(tp)
			}
		}
	}
}

// runCmpTestCmd implements `llgo2 cmptest [-gen] [build flags] package [args...]`.
// Compiles and runs the target with llgo2, formats `#stdout/#stderr/#exit`, and
// compares against `llgo.expect` (or writes it with `-gen`) or a reference `go build` run.
func runCmpTestCmd(o moduleCmdOpts, genExpect bool) {
	tmp, err := os.MkdirTemp("", "llgo2-cmptest-*")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(tmp)

	exeName := "llgo2_prog" + targetExeSuffix(o.spec)
	if o.spec != nil && o.spec.IsWasm() {
		exeName = "llgo2_prog.wasm"
	} else if o.spec != nil && o.spec.Embedded {
		exeName = "llgo2_prog.elf"
	}
	binPath := filepath.Join(tmp, exeName)
	buildOpts := o
	buildOpts.sub = "build"
	buildOpts.outPath = binPath
	runModuleCmd(buildOpts)

	actual, err := runCapturedCmd(execTargetCmd(o.spec, binPath, o.progArgs), o.execCmd, binPath, o.progArgs, o.stripGOFLAGS)
	if err != nil {
		fatal(fmt.Errorf("cmptest run llgo2 binary: %w", err))
	}

	expectPath := filepath.Join(o.dir, "llgo.expect")
	if genExpect {
		if _, serr := os.Stat(expectPath); serr == nil {
			fatal(fmt.Errorf("cmptest -gen: %s already exists", expectPath))
		}
		if err := os.WriteFile(expectPath, []byte(actual), 0o644); err != nil {
			fatal(err)
		}
		fmt.Printf("generated %s\n", expectPath)
		return
	}

	var expected string
	var expectLabel string
	if raw, rerr := os.ReadFile(expectPath); rerr == nil {
		expected = string(raw)
		expectLabel = expectPath
	} else {
		goBin, gerr := findRealGoTool()
		if gerr != nil {
			fatal(fmt.Errorf("cmptest reference build: %w", gerr))
		}
		refBin := filepath.Join(tmp, "ref_prog"+targetExeSuffix(o.spec))
		buildArgs := []string{"build", "-o", refBin}
		if len(o.goFiles) > 0 {
			buildArgs = append(buildArgs, o.goFiles...)
		} else {
			buildArgs = append(buildArgs, ".")
		}
		refBuild := exec.Command(goBin, buildArgs...)
		refBuild.Dir = o.dir
		refBuild.Env = passthroughEnv()
		if bout, berr := refBuild.CombinedOutput(); berr != nil {
			fatal(fmt.Errorf("cmptest reference go build failed: %v\n%s", berr, string(bout)))
		}
		refCmd := exec.Command(refBin, o.progArgs...)
		expected, err = runCapturedCmd(refCmd, nil, refBin, o.progArgs, o.stripGOFLAGS)
		if err != nil {
			fatal(fmt.Errorf("cmptest run reference binary: %w", err))
		}
		expectLabel = "go reference"
	}

	if actual != expected {
		fmt.Fprintf(os.Stderr, "cmptest mismatch against %s:\n--- expected ---\n%s--- actual ---\n%s", expectLabel, expected, actual)
		os.Exit(1)
	}
}

func runCapturedCmd(cmd *exec.Cmd, execWrapper []string, binPath string, progArgs []string, stripGOFLAGS bool) (string, error) {
	if len(execWrapper) > 0 {
		args := make([]string, 0, len(execWrapper)+len(progArgs))
		args = append(args, execWrapper[1:]...)
		args = append(args, binPath)
		args = append(args, progArgs...)
		cmd = exec.Command(execWrapper[0], args...)
	}
	if stripGOFLAGS {
		cmd.Env = filterOutCLIEnv(os.Environ(), "GOFLAGS")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return "", err
		}
	}
	var b strings.Builder
	b.WriteString("#stdout\n")
	b.WriteString(stdout.String())
	if stdout.Len() > 0 && !strings.HasSuffix(stdout.String(), "\n") {
		b.WriteByte('\n')
	}
	b.WriteString("#stderr\n")
	b.WriteString(stderr.String())
	if stderr.Len() > 0 && !strings.HasSuffix(stderr.String(), "\n") {
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "#exit %d\n", exitCode)
	return b.String(), nil
}

func filterOutCLIEnv(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

// runToolSymbolize implements `llgo2 tool symbolize <module.wasm>`, resolving
// WebAssembly traceback locations from stdin using `<module.wasm>.pclntab` or
// DWARF `.debug_line`/`.debug_info` custom sections embedded in `<module.wasm>`.
func runToolSymbolize(args []string) {
	if len(args) != 1 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(os.Stderr, "usage: llgo2 tool symbolize <module.wasm>")
		if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
			return
		}
		os.Exit(2)
	}
	wasmPath := args[0]
	wasmBytes, err := os.ReadFile(wasmPath)
	if err != nil {
		fatal(err)
	}
	if len(wasmBytes) < 8 || string(wasmBytes[:4]) != "\x00asm" {
		fatal(fmt.Errorf("%s is not a valid WebAssembly module", wasmPath))
	}

	locs := loadWasmSymbolTable(wasmPath, wasmBytes)

	reLoc := regexp.MustCompile(`^(.*)\?\?\? \[pc=([^\]]+)\] \[llgo-location=(\d+)\](.*)$`)
	rePC := regexp.MustCompile(`^(.*)\?\?\? \[pc=0x([0-9a-fA-F]+)\](.*)$`)

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()

	var pendingFileLine string
	for sc.Scan() {
		line := sc.Text()
		if pendingFileLine != "" && strings.HasPrefix(strings.TrimSpace(line), "???:") {
			fmt.Fprintf(w, "\t%s\n", pendingFileLine)
			pendingFileLine = ""
			continue
		}
		pendingFileLine = ""
		if m := reLoc.FindStringSubmatch(line); m != nil {
			if id, perr := strconv.ParseUint(m[3], 10, 64); perr == nil {
				if sym, ok := locs.byID[id]; ok {
					fmt.Fprintf(w, "%s%s%s\n", m[1], sym.fn, m[4])
					pendingFileLine = fmt.Sprintf("%s:%d", sym.file, sym.line)
					continue
				}
			}
		}
		if m := rePC.FindStringSubmatch(line); m != nil {
			if pc, perr := strconv.ParseUint(m[2], 16, 64); perr == nil {
				if sym, ok := locs.lookupPC(pc); ok {
					fmt.Fprintf(w, "%s%s%s\n", m[1], sym.fn, m[3])
					pendingFileLine = fmt.Sprintf("%s:%d", sym.file, sym.line)
					continue
				}
			}
		}
		fmt.Fprintln(w, line)
	}
	if err := sc.Err(); err != nil {
		fatal(err)
	}
}

type wasmSymLoc struct {
	pc   uint64
	fn   string
	file string
	line int
}

type wasmSymTable struct {
	byID map[uint64]wasmSymLoc
	byPC []wasmSymLoc
}

func (t *wasmSymTable) lookupPC(pc uint64) (wasmSymLoc, bool) {
	if len(t.byPC) == 0 {
		return wasmSymLoc{}, false
	}
	i := sort.Search(len(t.byPC), func(k int) bool { return t.byPC[k].pc > pc }) - 1
	if i >= 0 && i < len(t.byPC) {
		return t.byPC[i], true
	}
	return wasmSymLoc{}, false
}

func loadWasmSymbolTable(wasmPath string, wasmBytes []byte) *wasmSymTable {
	t := &wasmSymTable{byID: map[uint64]wasmSymLoc{}}
	// 1. Optional sidecar `<module.wasm>.pclntab` (binary LLGO2PCL or JSON map).
	if side, err := os.ReadFile(wasmPath + ".pclntab"); err == nil {
		if sc, derr := wasmpack.DecodePclntabSidecar(side); derr == nil {
			for i, e := range sc.Entries {
				fn := e.FuncName
				if fn == "" {
					fn = "wasm_func"
				}
				loc := wasmSymLoc{pc: e.PC, fn: fn, file: e.File, line: int(e.Line)}
				t.byID[uint64(i)] = loc
				t.byPC = append(t.byPC, loc)
			}
		} else {
			var sideDoc struct {
				Locations map[string]struct {
					Func string `json:"func"`
					File string `json:"file"`
					Line int    `json:"line"`
					PC   uint64 `json:"pc"`
				} `json:"locations"`
			}
			if json.Unmarshal(side, &sideDoc) == nil {
				for k, v := range sideDoc.Locations {
					if id, err := strconv.ParseUint(k, 10, 64); err == nil {
						loc := wasmSymLoc{pc: v.PC, fn: v.Func, file: v.File, line: v.Line}
						t.byID[id] = loc
						if v.PC != 0 {
							t.byPC = append(t.byPC, loc)
						}
					}
				}
			}
		}
	}
	// 2. Follow external_debug_info sibling `.debug.wasm` if deployed Wasm stripped DWARF.
	dwarfBytes := wasmBytes
	if extURL, ok, err := wasmpack.ExternalDebugURL(wasmBytes); err == nil && ok && extURL != "" {
		cand := extURL
		if !filepath.IsAbs(cand) {
			cand = filepath.Join(filepath.Dir(wasmPath), cand)
		}
		if extData, rerr := os.ReadFile(cand); rerr == nil {
			dwarfBytes = extData
		}
	}
	// 3. Parse custom DWARF sections (.debug_info/.debug_abbrev/.debug_line/.debug_str) from Wasm.
	secs := parseWasmCustomSections(dwarfBytes)
	if len(secs[".debug_info"]) > 0 && len(secs[".debug_line"]) > 0 {
		dw, err := dwarf.New(secs[".debug_abbrev"], nil, nil, secs[".debug_info"], secs[".debug_line"], nil, nil, secs[".debug_str"])
		if err == nil {
			r := dw.Reader()
			for {
				ent, err := r.Next()
				if err != nil || ent == nil {
					break
				}
				if ent.Tag == dwarf.TagCompileUnit {
					lr, err := dw.LineReader(ent)
					if err != nil || lr == nil {
						continue
					}
					var le dwarf.LineEntry
					for lr.Next(&le) == nil {
						if le.File != nil && le.Line > 0 {
							t.byPC = append(t.byPC, wasmSymLoc{
								pc:   le.Address,
								fn:   "wasm_func",
								file: le.File.Name,
								line: le.Line,
							})
						}
					}
				}
			}
		}
	}
	_ = binary.LittleEndian
	sort.Slice(t.byPC, func(i, j int) bool { return t.byPC[i].pc < t.byPC[j].pc })
	return t
}

func parseWasmCustomSections(data []byte) map[string][]byte {
	out := map[string][]byte{}
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		return out
	}
	pos := 8
	for pos < len(data) {
		secID := data[pos]
		pos++
		secLen, n := readUleb128(data[pos:])
		if n <= 0 || pos+n+int(secLen) > len(data) {
			break
		}
		pos += n
		body := data[pos : pos+int(secLen)]
		pos += int(secLen)
		if secID != 0 {
			continue
		}
		nlen, nn := readUleb128(body)
		if nn <= 0 || nn+int(nlen) > len(body) {
			continue
		}
		name := string(body[nn : nn+int(nlen)])
		out[name] = body[nn+int(nlen):]
	}
	return out
}
