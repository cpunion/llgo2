package pprof_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/pprof"
	"strings"
	"testing"
)

func TestIndexRoot(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
	rec := httptest.NewRecorder()
	pprof.Index(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), "profile") {
		t.Fatalf("unexpected Index response: %q", rec.Body.String())
	}
}

func TestCmdline(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil)
	rec := httptest.NewRecorder()
	pprof.Cmdline(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if rec.Body.Len() == 0 {
		t.Fatal("cmdline response is empty")
	}
}

func TestHandlerFactory(t *testing.T) {
	h := pprof.Handler("goroutine")
	if h == nil {
		t.Fatal("Handler(goroutine) returned nil")
	}
}

func TestSymbolProfileAndTraceHandlers(t *testing.T) {
	reqSym := httptest.NewRequest(http.MethodGet, "/debug/pprof/symbol", nil)
	recSym := httptest.NewRecorder()
	pprof.Symbol(recSym, reqSym)
	if recSym.Code != http.StatusOK || !strings.Contains(recSym.Body.String(), "num_symbols:") {
		t.Fatalf("Symbol status=%d body=%q", recSym.Code, recSym.Body.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	reqProf := httptest.NewRequest(http.MethodGet, "/debug/pprof/profile?seconds=1", nil).WithContext(ctx)
	recProf := httptest.NewRecorder()
	pprof.Profile(recProf, reqProf)
	if recProf.Code != http.StatusOK && recProf.Code != http.StatusBadRequest {
		t.Fatalf("Profile status=%d, want 200 or 400", recProf.Code)
	}

	reqTrace := httptest.NewRequest(http.MethodGet, "/debug/pprof/trace?seconds=1", nil).WithContext(ctx)
	recTrace := httptest.NewRecorder()
	pprof.Trace(recTrace, reqTrace)
	if recTrace.Code != http.StatusOK && recTrace.Code != http.StatusBadRequest {
		t.Fatalf("Trace status=%d, want 200 or 400", recTrace.Code)
	}
}
