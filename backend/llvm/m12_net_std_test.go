package llvm_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func runM12VsGo(t *testing.T, be backend.Backend, cacheDir, modName, src string) {
	t.Helper()
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module "+modName+"\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// Reference output from host `go run`.
	refCtx, refCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer refCancel()
	refCmd := exec.CommandContext(refCtx, "go", "run", ".")
	refCmd.Dir = pkgDir
	refOut, err := refCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go run reference failed: %v\n%s", err, string(refOut))
	}

	outBin := filepath.Join(tmp, "app_bin")
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   cacheDir,
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO0},
	})
	if err != nil {
		t.Fatalf("llgo2 build failed: %v", err)
	}

	runCtx, runCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer runCancel()
	gotOut, err := exec.CommandContext(runCtx, outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("llgo2 binary run failed: %v\n%s", err, string(gotOut))
	}
	if string(gotOut) != string(refOut) {
		t.Fatalf("output mismatch vs go run:\n--- got (llgo2) ---\n%s\n--- want (go) ---\n%s", string(gotOut), string(refOut))
	}
}

func TestM12NetHTTPAndStdlibVsGo(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	sharedCache := filepath.Join(t.TempDir(), "cache")

	t.Run("NetTCP_Context_Timer_SyncPool", func(t *testing.T) {
		src := `package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

func main() {
	var pool sync.Pool
	pool.Put("pooled")
	pv := pool.Get().(string)

	// Timer Stop/Reset/AfterFunc + context.AfterFunc.
	tmr := time.NewTimer(time.Hour)
	wasActive := tmr.Stop()
	tmr.Reset(15 * time.Millisecond)
	<-tmr.C

	afDone := make(chan struct{})
	time.AfterFunc(10*time.Millisecond, func() { close(afDone) })
	<-afDone

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctxDone := make(chan struct{})
	stopAF := context.AfterFunc(ctx, func() { close(ctxDone) })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("hello-net-m12"))
	}()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(conn)
	conn.Close()
	if err != nil {
		panic(err)
	}
	cancel()
	<-ctxDone
	fmt.Printf("pool=%s active=%v stop=%v recv=%s\n", pv, wasActive, stopAF(), string(data))
}
`
		runM12VsGo(t, be, sharedCache, "m12net", src)
	})

	t.Run("NetHTTP_Crypto_Regexp_JSON", func(t *testing.T) {
		src := `package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
)

type Resp struct {
	Msg string ` + "`json:\"msg\"`" + `
	N   int    ` + "`json:\"n\"`" + `
}

func main() {
	sum := sha256.Sum256([]byte("llgo2-m12"))
	h := hex.EncodeToString(sum[:])
	re := regexp.MustCompile(` + "`^([0-9a-f]{12})[0-9a-f]{52}$`" + `)
	sub := re.FindStringSubmatch(h)
	allDigits := regexp.MustCompile(` + "`\\d+`" + `).FindAllString("a12b345c6", -1)
	ctEq := subtle.ConstantTimeCompare(sum[:], sum[:])
	ctSel := subtle.ConstantTimeSelect(1, 42, 99)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Resp{Msg: "hi-" + r.URL.Query().Get("name"), N: 42})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/hello?name=llgo2")
	if err != nil {
		panic(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		panic(err)
	}
	fmt.Printf("sub=%s digits=%v ct=%d,%d status=%d body=%s\n",
		sub[1], allDigits, ctEq, ctSel, resp.StatusCode, strings.TrimSpace(string(body)))
}
`
		runM12VsGo(t, be, sharedCache, "m12http", src)
	})

	t.Run("LanguageSemantics_Switch_RangeFunc_Runes_PromotedIface_Select", func(t *testing.T) {
		src := `package main

import (
	"bytes"
	"fmt"
	"iter"
	"slices"
)

// Package var InitOrder dependency (a depends on b).
var initA = initB + 10
var initB = 32

type inner struct{ val int }

func (in *inner) Get() int { return in.val }

type wrapper struct{ *inner }

type getter interface{ Get() int }

func seqRange(n int) iter.Seq[int] {
	return func(yield func(int) bool) {
		for i := 0; i < n; i++ {
			if !yield(i * i) {
				return
			}
		}
	}
}

func findFirstOver(seq iter.Seq[int], lim int) int {
	for v := range seq {
		if v > lim {
			return v
		}
	}
	return -1
}

func main() {
	// 1. switch break inside for + labeled break + fallthrough into default.
	swOut := ""
	for i := 0; i < 4; i++ {
		BigSw:
		switch i {
		case 0:
			swOut += "0"
			break
		case 1:
			swOut += "1"
			fallthrough
		case 2:
			swOut += "2"
			if i == 2 {
				break BigSw
			}
			fallthrough
		default:
			swOut += "D"
		}
		swOut += ","
	}

	// 2. range-over-func (slices.Collect + early return + break/continue).
	collected := slices.Collect(seqRange(5))
	firstOver := findFirstOver(seqRange(10), 20)
	sumOdd := 0
	for v := range seqRange(6) {
		if v%2 == 0 {
			continue
		}
		sumOdd += v
		if sumOdd > 5 {
			break
		}
	}

	// 3. []rune <-> string UTF-8 roundtrip + loop zero-init of var buf bytes.Buffer.
	runes := []rune("πλα-Go")
	roundtrip := string(runes)
	var bufLens []int
	for i := 0; i < 3; i++ {
		var b bytes.Buffer
		b.WriteString("xy")
		bufLens = append(bufLens, b.Len())
	}

	// 4. Promoted method on value-embedded pointer field in interface + bitwise &^ / ^x.
	var g getter = wrapper{&inner{val: 77}}
	bitMask := uint8(0xFF) &^ uint8(0x0F)
	bitMask &^= 0x30
	inv := ^uint8(0x0F)

	// 5. Recoverable panic on send-to-closed-channel + 0-byte chan struct{} rendezvous.
	ch := make(chan struct{})
	close(ch)
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		ch <- struct{}{}
	}()

	fmt.Printf("init=%d sw=%s col=%v first=%d odd=%d rt=%s(%d) bl=%v g=%d bits=%x,%x pan=%v\n",
		initA, swOut, collected, firstOver, sumOdd, roundtrip, len(runes), bufLens, g.Get(), bitMask, inv, panicked)
}
`
		runM12VsGo(t, be, sharedCache, "m12lang", src)
	})
}
