// Command llgo2 is the CLI entrypoint for the LLGo2 compiler.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	outPath := fs.String("o", "", "output executable path")
	goVer := fs.String("gover", "go1.26", "Go language version (go1.20-go1.28)")
	optFlag := fs.String("O", "0", "optimization level: 0, 1, 2, 3, s, z")
	namedTarget := fs.String("target", "", "named target profile (e.g. wasi, esp32c3, cortex-m4)")
	backendFlag := fs.String("backend", "auto", "codegen backend: auto, llvm, tier0")
	_ = fs.Parse(os.Args[2:])
	if fs.NArg() < 1 {
		usage()
		os.Exit(2)
	}
	srcArg := fs.Arg(0)
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, *namedTarget)
	if err != nil {
		fatal(err)
	}
	opt := parseOpt(*optFlag)
	mode := router.Mode(*backendFlag)
	var primary backend.Backend
	if mode != router.ModeTier0 {
		primary, err = llvm.New(spec, opt, opt == backend.OptOs || opt == backend.OptOz)
		if err != nil {
			fatal(err)
		}
	}
	be := router.New(mode, primary, "llvm-22")
	defer be.Close()

	rtPath := findRuntimeC()
	if st, err := os.Stat(srcArg); err == nil && st.IsDir() && sub != "ir" {
		runModuleCmd(sub, srcArg, *outPath, spec, be, opt, rtPath, fs.Args()[1:])
		return
	}

	srcBytes, err := os.ReadFile(srcArg)
	if err != nil {
		fatal(err)
	}
	req := driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: *goVer,
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: srcArg, Src: string(srcBytes)}},
		Backend:   be,
		RuntimeC:  rtPath,
		Opts: backend.Options{
			OptLevel:   opt,
			EmitIR:     sub == "ir",
			EmitObject: sub != "ir",
		},
	}

	switch sub {
	case "ir":
		res, err := driver.CompilePackage(req)
		if err != nil {
			fatal(err)
		}
		fmt.Print(res.IR)
	case "build":
		if *outPath == "" {
			*outPath = "a.out"
		}
		req.OutputPath = *outPath
		if _, err := driver.BuildExecutable(req); err != nil {
			fatal(err)
		}
	case "run":
		tmp, err := os.MkdirTemp("", "llgo2-run-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		bin := filepath.Join(tmp, "prog")
		req.OutputPath = bin
		if _, err := driver.BuildExecutable(req); err != nil {
			fatal(err)
		}
		cmd := exec.Command(bin, fs.Args()[1:]...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			fatal(err)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func parseOpt(s string) backend.OptLevel {
	switch s {
	case "1":
		return backend.OptO1
	case "2":
		return backend.OptO2
	case "3":
		return backend.OptO3
	case "s":
		return backend.OptOs
	case "z":
		return backend.OptOz
	default:
		return backend.OptO0
	}
}

func findRuntimeC() string {
	candidates := []string{
		"runtime/c/llgo2_rt.c",
		"../runtime/c/llgo2_rt.c",
	}
	if root := os.Getenv("LLGO2_ROOT"); root != "" {
		candidates = append([]string{filepath.Join(root, "runtime/c/llgo2_rt.c")}, candidates...)
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func runModuleCmd(sub, dir, outPath string, spec *target.Spec, be backend.Backend, opt backend.OptLevel, rtPath string, progArgs []string) {
	cacheDir, _ := os.UserCacheDir()
	if cacheDir != "" {
		cacheDir = filepath.Join(cacheDir, "llgo2", "build-cache")
	}
	var binPath string
	if sub == "run" {
		tmp, err := os.MkdirTemp("", "llgo2-modrun-*")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		binPath = filepath.Join(tmp, "prog")
	} else {
		if outPath == "" {
			outPath = "a.out"
		}
		binPath = outPath
	}
	_, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: opt, EmitObject: true},
		CacheDir:   cacheDir,
		RuntimeC:   rtPath,
		OutputPath: binPath,
	})
	if err != nil {
		fatal(err)
	}
	if sub == "run" {
		cmd := exec.Command(binPath, progArgs...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			fatal(err)
		}
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: llgo2 <build|run|ir> [-o out] [-O 0|2|s|z] [-gover go1.26] [-target name] [-backend auto|llvm|tier0] <file.go|dir>")
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "llgo2:", err)
	os.Exit(1)
}
