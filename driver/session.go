package driver

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/xgo-dev/llgo2/driver/exportcache"
	"github.com/xgo-dev/llgo2/hir"
)

// BuildSession shares concurrency-safe in-memory caches, in-flight compilation
// deduplication (singleflight), and a unified concurrency semaphore across
// multiple BuildModule / TestModule invocations inside one process (such as
// multi-package `llgo2 test ./...`).
//
// Zero package-level mutable state is used so multiple sessions remain isolated.
type BuildSession struct {
	ExpStore          *exportcache.Store
	Sem               chan struct{}
	MIRSem            chan struct{}
	Workers           int
	SharedStdlibCache bool

	hirMu    sync.RWMutex
	hirBlobs map[string][]byte
	hirOrder []string
	hirBytes int64

	reachMu    sync.RWMutex
	reachBlobs map[string][]byte
	reachOrder []string
	reachBytes int64

	objMu     sync.Mutex
	objFlight map[string]*objFlightCall

	rtMu     sync.Mutex
	rtFlight map[string]*rtFlightCall
}

const (
	maxSessionHIRBytes   int64 = 256 << 20 // 256 MiB cap for in-memory HIR blobs
	maxSessionReachBytes int64 = 64 << 20  // 64 MiB cap for in-memory reach plans
)

type objFlightCall struct {
	done  chan struct{}
	paths []string
	err   error
}

type rtFlightCall struct {
	done    chan struct{}
	obj     string
	bcPaths []string
	err     error
}

// NewBuildSession initializes a BuildSession backed by cacheDir (may be empty)
// with unified concurrency limit workers (<= 0 defaults to GOMAXPROCS).
func NewBuildSession(cacheDir string, workers int, sharedStdlibCache bool) *BuildSession {
	if workers <= 0 {
		if v := strings.TrimSpace(os.Getenv("LLGO2_JOBS")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				workers = n
			}
		}
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers < 1 {
		workers = 1
	}
	var exp *exportcache.Store
	if cacheDir != "" {
		exp = exportcache.New(filepath.Join(cacheDir, "exp"))
	} else {
		exp = exportcache.New("")
	}
	return &BuildSession{
		ExpStore:          exp,
		Sem:               make(chan struct{}, workers),
		MIRSem:            make(chan struct{}, workers),
		Workers:           workers,
		SharedStdlibCache: sharedStdlibCache,
		hirBlobs:          make(map[string][]byte, 256),
		reachBlobs:        make(map[string][]byte, 64),
		objFlight:         make(map[string]*objFlightCall),
		rtFlight:          make(map[string]*rtFlightCall),
	}
}

// LookupHIR returns a fresh *hir.Reader opened from an in-memory cached HIR blob.
// Each caller receives its own *hir.Reader so lazy DecodeBody maps never race.
func (s *BuildSession) LookupHIR(aid string) (*hir.Reader, bool) {
	if s == nil || aid == "" {
		return nil, false
	}
	s.hirMu.RLock()
	blob, ok := s.hirBlobs[aid]
	s.hirMu.RUnlock()
	if !ok || len(blob) == 0 {
		return nil, false
	}
	r, err := hir.Open(blob)
	if err != nil {
		return nil, false
	}
	return r, true
}

// StoreHIR caches an immutable encoded HIR blob in memory, enforcing a FIFO byte budget.
func (s *BuildSession) StoreHIR(aid string, blob []byte) {
	if s == nil || aid == "" || len(blob) == 0 || int64(len(blob)) > maxSessionHIRBytes {
		return
	}
	s.hirMu.Lock()
	if prev, exists := s.hirBlobs[aid]; exists {
		s.hirBytes -= int64(len(prev))
		s.hirBlobs[aid] = blob
		s.hirBytes += int64(len(blob))
		s.hirMu.Unlock()
		return
	}
	for s.hirBytes+int64(len(blob)) > maxSessionHIRBytes && len(s.hirOrder) > 0 {
		evict := s.hirOrder[0]
		s.hirOrder = s.hirOrder[1:]
		if b, ok := s.hirBlobs[evict]; ok {
			s.hirBytes -= int64(len(b))
			delete(s.hirBlobs, evict)
		}
	}
	s.hirBlobs[aid] = blob
	s.hirOrder = append(s.hirOrder, aid)
	s.hirBytes += int64(len(blob))
	s.hirMu.Unlock()
}

// LookupReach retrieves a cached serialized reachability plan from memory.
func (s *BuildSession) LookupReach(key string) ([]byte, bool) {
	if s == nil || key == "" {
		return nil, false
	}
	s.reachMu.RLock()
	b, ok := s.reachBlobs[key]
	s.reachMu.RUnlock()
	return b, ok
}

// StoreReach caches a serialized reachability plan in memory, enforcing a FIFO byte budget.
func (s *BuildSession) StoreReach(key string, data []byte) {
	if s == nil || key == "" || len(data) == 0 || int64(len(data)) > maxSessionReachBytes {
		return
	}
	s.reachMu.Lock()
	if prev, exists := s.reachBlobs[key]; exists {
		s.reachBytes -= int64(len(prev))
		s.reachBlobs[key] = data
		s.reachBytes += int64(len(data))
		s.reachMu.Unlock()
		return
	}
	for s.reachBytes+int64(len(data)) > maxSessionReachBytes && len(s.reachOrder) > 0 {
		evict := s.reachOrder[0]
		s.reachOrder = s.reachOrder[1:]
		if b, ok := s.reachBlobs[evict]; ok {
			s.reachBytes -= int64(len(b))
			delete(s.reachBlobs, evict)
		}
	}
	s.reachBlobs[key] = data
	s.reachOrder = append(s.reachOrder, key)
	s.reachBytes += int64(len(data))
	s.reachMu.Unlock()
}

// DoObj deduplicates concurrent compilation of the same cache objKey across
// parallel BuildModule calls in this session.
func (s *BuildSession) DoObj(key string, fn func() ([]string, error)) ([]string, error) {
	if s == nil || key == "" {
		return fn()
	}
	s.objMu.Lock()
	if c, ok := s.objFlight[key]; ok {
		s.objMu.Unlock()
		<-c.done
		return c.paths, c.err
	}
	c := &objFlightCall{done: make(chan struct{})}
	s.objFlight[key] = c
	s.objMu.Unlock()

	c.paths, c.err = fn()
	close(c.done)

	s.objMu.Lock()
	delete(s.objFlight, key)
	s.objMu.Unlock()
	return c.paths, c.err
}

// DoRuntime deduplicates concurrent C runtime compilation/archiving across
// parallel BuildModule calls in this session.
func (s *BuildSession) DoRuntime(key string, fn func() (string, []string, error)) (string, []string, error) {
	if s == nil || key == "" {
		return fn()
	}
	s.rtMu.Lock()
	if c, ok := s.rtFlight[key]; ok {
		s.rtMu.Unlock()
		<-c.done
		return c.obj, c.bcPaths, c.err
	}
	c := &rtFlightCall{done: make(chan struct{})}
	s.rtFlight[key] = c
	s.rtMu.Unlock()

	c.obj, c.bcPaths, c.err = fn()
	close(c.done)

	s.rtMu.Lock()
	delete(s.rtFlight, key)
	s.rtMu.Unlock()
	return c.obj, c.bcPaths, c.err
}
