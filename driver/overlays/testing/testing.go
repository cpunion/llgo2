//go:build llgo2

package testing

import (
	"fmt"
	"os"
	"strings"
	"time"
)

type testStop struct{}

// TB is the interface common to T and B.
type TB interface {
	Cleanup(func())
	Error(args ...any)
	Errorf(format string, args ...any)
	Fail()
	FailNow()
	Failed() bool
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Helper()
	Log(args ...any)
	Logf(format string, args ...any)
	Name() string
	Setenv(key, value string)
	Skip(args ...any)
	SkipNow()
	Skipf(format string, args ...any)
	Skipped() bool
	TempDir() string
}

// T is a type passed to Test functions to manage test state and support formatted test logs.
type T struct {
	name     string
	failed   bool
	skipped  bool
	cleanups []func()
}

// InternalTest is an internal type used by synthesized test mains.
type InternalTest struct {
	Name string
	F    func(*T)
}

var verboseFlag bool

// Verbose reports whether the -v flag is set.
func Verbose() bool { return verboseFlag }

// Short reports whether the -test.short flag is set.
func Short() bool { return false }

// Testing reports whether the current code is being run in a test.
func Testing() bool { return true }

// AllocsPerRun runs f once to warm up, then runs times, and returns 0 (stub).
func AllocsPerRun(runs int, f func()) float64 {
	f()
	for i := 0; i < runs; i++ {
		f()
	}
	return 0
}

// PB is used by B.RunParallel.
type PB struct {
	remaining int
}

func (pb *PB) Next() bool {
	if pb.remaining <= 0 {
		return false
	}
	pb.remaining--
	return true
}

// B is a type passed to Benchmark functions to manage benchmark timing.
type B struct {
	T
	N         int
	loopCount int
}

func (b *B) ResetTimer()                     {}
func (b *B) StartTimer()                     {}
func (b *B) StopTimer()                      {}
func (b *B) ReportAllocs()                   {}
func (b *B) SetBytes(n int64)                {}
func (b *B) ReportMetric(n float64, unit string) {}
func (b *B) SetParallelism(p int)            {}
func (b *B) Loop() bool {
	if b.loopCount >= b.N {
		return false
	}
	b.loopCount++
	return true
}
func (b *B) Run(name string, f func(b *B)) bool {
	sub := &B{T: T{name: b.name + "/" + name}, N: 1}
	f(sub)
	return !sub.failed
}
func (b *B) RunParallel(body func(*PB)) {
	pb := &PB{remaining: b.N}
	if pb.remaining <= 0 {
		pb.remaining = 1
	}
	body(pb)
}

func (t *T) Parallel()                     {}
func (t *T) Deadline() (time.Time, bool)   { return time.Time{}, false }
func (t *T) Name() string                  { return t.name }
func (t *T) Helper()          {}
func (t *T) Fail()            { t.failed = true }
func (t *T) Failed() bool     { return t.failed }
func (t *T) Skipped() bool    { return t.skipped }
func (t *T) FailNow()         { t.failed = true; panic(testStop{}) }
func (t *T) SkipNow()         { t.skipped = true; panic(testStop{}) }
func (t *T) Cleanup(f func()) { t.cleanups = append(t.cleanups, f) }

func (t *T) Log(args ...any) {
	fmt.Printf("    %s: %s\n", t.name, strings.TrimRight(fmt.Sprintln(args...), "\n"))
}

func (t *T) Logf(format string, args ...any) {
	fmt.Printf("    %s: %s\n", t.name, fmt.Sprintf(format, args...))
}

func (t *T) Error(args ...any) {
	t.Log(args...)
	t.Fail()
}

func (t *T) Errorf(format string, args ...any) {
	t.Logf(format, args...)
	t.Fail()
}

func (t *T) Fatal(args ...any) {
	t.Log(args...)
	t.FailNow()
}

func (t *T) Fatalf(format string, args ...any) {
	t.Logf(format, args...)
	t.FailNow()
}

func (t *T) Skip(args ...any) {
	t.Log(args...)
	t.SkipNow()
}

func (t *T) Skipf(format string, args ...any) {
	t.Logf(format, args...)
	t.SkipNow()
}

func (t *T) Setenv(key, value string) {
	prev, had := os.LookupEnv(key)
	_ = os.Setenv(key, value)
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func (t *T) TempDir() string {
	dir := fmt.Sprintf("/tmp/llgo2-test-%d", time.Now().UnixNano())
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func (t *T) runCleanups() {
	for i := len(t.cleanups) - 1; i >= 0; i-- {
		t.cleanups[i]()
	}
	t.cleanups = nil
}

// Run runs f as a subtest of t called name.
func (t *T) Run(name string, f func(t *T)) bool {
	sub := &T{name: t.name + "/" + name}
	if verboseFlag {
		fmt.Printf("=== RUN   %s\n", sub.name)
	}
	t0 := time.Now()
	func() {
		defer func() {
			r := recover()
			sub.runCleanups()
			if r != nil {
				if _, ok := r.(testStop); !ok {
					sub.failed = true
					fmt.Printf("    %s: panic: %v\n", sub.name, r)
				}
			}
		}()
		f(sub)
	}()
	dur := time.Since(t0)
	if sub.failed {
		t.failed = true
		fmt.Printf("--- FAIL: %s (%.2fs)\n", sub.name, dur.Seconds())
		return false
	}
	if sub.skipped {
		if verboseFlag {
			fmt.Printf("--- SKIP: %s (%.2fs)\n", sub.name, dur.Seconds())
		}
		return true
	}
	if verboseFlag {
		fmt.Printf("--- PASS: %s (%.2fs)\n", sub.name, dur.Seconds())
	}
	return true
}

func matchTestPattern(name, pat string) bool {
	if pat == "" {
		return true
	}
	for _, alt := range strings.Split(pat, "|") {
		if alt == "" {
			continue
		}
		anchorStart := strings.HasPrefix(alt, "^")
		if anchorStart {
			alt = alt[1:]
		}
		anchorEnd := strings.HasSuffix(alt, "$")
		if anchorEnd {
			alt = alt[:len(alt)-1]
		}
		if anchorStart && anchorEnd {
			if name == alt {
				return true
			}
		} else if anchorStart {
			if strings.HasPrefix(name, alt) {
				return true
			}
		} else if anchorEnd {
			if strings.HasSuffix(name, alt) {
				return true
			}
		} else {
			if strings.Contains(name, alt) {
				return true
			}
		}
	}
	return false
}

func parsePositiveInt(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// RunTests executes a list of discovered tests and exits 0 on pass or 1 on failure.
func RunTests(tests []InternalTest) {
	var runPat string
	count := 1
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "-v" || arg == "-test.v" {
			verboseFlag = true
		} else if strings.HasPrefix(arg, "-test.run=") {
			runPat = strings.TrimPrefix(arg, "-test.run=")
		} else if strings.HasPrefix(arg, "-run=") {
			runPat = strings.TrimPrefix(arg, "-run=")
		} else if (arg == "-test.run" || arg == "-run") && i+1 < len(os.Args) {
			i++
			runPat = os.Args[i]
		} else if strings.HasPrefix(arg, "-test.count=") {
			if n := parsePositiveInt(strings.TrimPrefix(arg, "-test.count=")); n > 0 {
				count = n
			}
		} else if strings.HasPrefix(arg, "-count=") {
			if n := parsePositiveInt(strings.TrimPrefix(arg, "-count=")); n > 0 {
				count = n
			}
		} else if (arg == "-test.count" || arg == "-count") && i+1 < len(os.Args) {
			i++
			if n := parsePositiveInt(os.Args[i]); n > 0 {
				count = n
			}
		} else if strings.HasPrefix(arg, "-test.parallel=") || strings.HasPrefix(arg, "-parallel=") {
			// Accepted for go test CLI compatibility.
		} else if (arg == "-test.parallel" || arg == "-parallel") && i+1 < len(os.Args) {
			i++
		}
	}
	failed := false
	for iter := 0; iter < count; iter++ {
		for _, tc := range tests {
			if !matchTestPattern(tc.Name, runPat) {
				continue
			}
			t := &T{name: tc.Name}
			if verboseFlag {
				fmt.Printf("=== RUN   %s\n", tc.Name)
			}
			t0 := time.Now()
			func() {
				defer func() {
					r := recover()
					t.runCleanups()
					if r != nil {
						if _, ok := r.(testStop); !ok {
							t.failed = true
							fmt.Printf("    %s: panic: %v\n", tc.Name, r)
						}
					}
				}()
				tc.F(t)
			}()
			dur := time.Since(t0)
			if t.failed {
				failed = true
				fmt.Printf("--- FAIL: %s (%.2fs)\n", tc.Name, dur.Seconds())
			} else if t.skipped {
				if verboseFlag {
					fmt.Printf("--- SKIP: %s (%.2fs)\n", tc.Name, dur.Seconds())
				}
			} else if verboseFlag {
				fmt.Printf("--- PASS: %s (%.2fs)\n", tc.Name, dur.Seconds())
			}
		}
	}
	if failed {
		fmt.Println("FAIL")
		os.Exit(1)
	}
	fmt.Println("PASS")
}
