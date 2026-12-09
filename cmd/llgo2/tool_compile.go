package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/router"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func runToolCompile(args []string) {
	var (
		files           []string
		importDirs      []string
		pkgPath         string
		outPath         string
		goVer           string
		langExplicit    bool
		errorCheck      bool
		unlimitedErrors bool
		completePkg     bool
		stdPkg          bool
		goExperiment    string
	)

	// Flags that consume the next argument when written without `=`.
	takesArg := map[string]bool{
		"-o": true, "-p": true, "-I": true, "-D": true, "-lang": true,
		"-d": true, "-c": true, "-buildid": true, "-importcfg": true,
		"-symabis": true, "-asmhdr": true, "-goversion": true, "-trimpath": true,
		"-embedcfg": true, "-pgo": true, "-pgoprofile": true, "-cover": true,
		"-coverpkg": true, "-covermode": true, "-coveragecfg": true,
		"-spectre": true, "-cpuprofile": true, "-memprofile": true,
		"-traceprofile": true, "-blockprofile": true, "-mutexprofile": true,
		"-linkobj": true, "-installsuffix": true, "-bench": true,
		"-gendwarfinl": true, "-G": true, "-goexperiment": true,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			files = append(files, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			files = append(files, a)
			continue
		}
		flagName := a
		flagVal := ""
		hasEq := false
		if eq := strings.IndexByte(a, '='); eq >= 0 {
			flagName = a[:eq]
			flagVal = a[eq+1:]
			hasEq = true
		} else if takesArg[flagName] && i+1 < len(args) {
			i++
			flagVal = args[i]
			hasEq = true
		}
		switch flagName {
		case "-V":
			fmt.Printf("compile version llgo2 %s/%s\n", currentGOOS(), currentGOARCH())
			return
		case "-h", "-help", "--help":
			fmt.Fprintln(os.Stderr, "usage: llgo2 tool compile [-V] [-B] [-C] [-N] [-l] [-m] [-c N] [-complete] [-std] [-e] [-lang ver] [-d flags] file.go...")
			return
		case "-o":
			outPath = flagVal
		case "-p":
			pkgPath = flagVal
		case "-I":
			if flagVal != "" {
				importDirs = append(importDirs, flagVal)
			}
		case "-lang":
			if flagVal != "" {
				goVer = flagVal
				langExplicit = true
			}
		case "-e":
			if !hasEq || flagVal == "" || flagVal == "1" || flagVal == "true" {
				unlimitedErrors = true
			} else if flagVal == "0" || flagVal == "false" {
				unlimitedErrors = false
			}
		case "-complete":
			completePkg = !hasEq || flagVal == "" || flagVal == "1" || flagVal == "true"
		case "-std":
			stdPkg = !hasEq || flagVal == "" || flagVal == "1" || flagVal == "true"
		case "-goexperiment":
			goExperiment = flagVal
		case "-C":
			errorCheck = true
		case "-B", "-N", "-l", "-m", "-c":
			// Accepted for Go / LLGo tool compile compatibility.
		case "-d":
			if strings.Contains(flagVal, "panic") {
				errorCheck = true
			}
		default:
			_ = hasEq
		}
	}

	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "llgo2 tool compile: no input files")
		os.Exit(2)
	}

	goos := os.Getenv("GOOS")
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := os.Getenv("GOARCH")
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	spec, err := target.Resolve(goos, goarch, "")
	if err != nil {
		fatal(err)
	}
	goroot := os.Getenv("GOROOT")
	if goroot == "" {
		goroot = runtime.GOROOT()
	}
	if goVer == "" {
		goVer = "go1.27"
	}

	var be backend.Backend
	if !errorCheck {
		primary, berr := llvm.New(spec, backend.OptO0, false)
		if berr != nil {
			fatal(berr)
		}
		be = router.New(router.ModeAuto, primary, "llvm-22")
		defer be.Close()
	}

	wd, _ := os.Getwd()
	res, err := driver.ToolCompile(driver.ToolCompileRequest{
		WorkDir:         wd,
		Files:           files,
		ImportDirs:      importDirs,
		PkgPath:         pkgPath,
		OutputPath:      outPath,
		GoVersion:       goVer,
		LangExplicit:    langExplicit,
		UnlimitedErrors: unlimitedErrors,
		Complete:        completePkg,
		Std:             stdPkg,
		GoExperiment:    goExperiment,
		GOROOT:          goroot,
		Target:          spec,
		Backend:         be,
		Opts:            backend.Options{OptLevel: backend.OptO0, EmitObject: true},
		ErrorCheck:      errorCheck,
	})
	if err != nil {
		if res != nil && len(res.Diagnostics) > 0 {
			for _, line := range res.Diagnostics {
				fmt.Fprintln(os.Stderr, line)
			}
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}
