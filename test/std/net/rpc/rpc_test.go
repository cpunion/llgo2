package rpc_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/rpc"
	"strings"
	"testing"
)

type Arith int

type Args struct {
	A int
	B int
}

func (a *Arith) Add(args *Args, reply *int) error {
	*reply = args.A + args.B
	return nil
}

func TestPipeRPC(t *testing.T) {
	srv := rpc.NewServer()
	if err := srv.RegisterName("Arith", new(Arith)); err != nil {
		t.Fatalf("RegisterName: %v", err)
	}

	sconn, cconn := net.Pipe()
	defer sconn.Close()
	defer cconn.Close()

	go srv.ServeConn(sconn)

	client := rpc.NewClient(cconn)
	defer client.Close()

	var reply int
	if err := client.Call("Arith.Add", &Args{A: 2, B: 3}, &reply); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if reply != 5 {
		t.Fatalf("reply = %d, want 5", reply)
	}

	var reply2 int
	call := client.Go("Arith.Add", &Args{A: 40, B: 2}, &reply2, make(chan *rpc.Call, 1))
	result := <-call.Done
	if result.Error != nil {
		t.Fatalf("Go error: %v", result.Error)
	}
	if reply2 != 42 {
		t.Fatalf("reply2 = %d, want 42", reply2)
	}

	if err := client.Close(); err != nil && err != rpc.ErrShutdown {
		t.Fatalf("second Close: %v", err)
	}
}

func TestPublicAPISymbols(t *testing.T) {
	if rpc.DefaultServer == nil {
		t.Fatal("DefaultServer is nil")
	}
	if rpc.DefaultRPCPath == "" || rpc.DefaultDebugPath == "" {
		t.Fatal("default paths must not be empty")
	}
	if rpc.ErrShutdown == nil {
		t.Fatal("ErrShutdown is nil")
	}

	var req rpc.Request
	req.ServiceMethod = "Arith.Add"
	req.Seq = 1
	var resp rpc.Response
	resp.ServiceMethod = req.ServiceMethod
	resp.Seq = req.Seq
	if resp.ServiceMethod != "Arith.Add" || resp.Seq != 1 {
		t.Fatalf("unexpected request/response values: %+v %+v", req, resp)
	}

	var se rpc.ServerError = "boom"
	if se.Error() != "boom" {
		t.Fatalf("ServerError.Error() = %q, want %q", se.Error(), "boom")
	}

	// Keep package-level convenience registrations exercised alongside isolated servers.
	if err := rpc.RegisterName("ArithPkg", new(Arith)); err != nil {
		t.Fatalf("rpc.RegisterName: %v", err)
	}
	if err := rpc.Register(new(Arith)); err != nil {
		t.Fatalf("rpc.Register: %v", err)
	}
	rpc.HandleHTTP()

	codecReq := newOneShotCodec("Arith.Add", &Args{A: 3, B: 4})
	if err := rpc.ServeRequest(codecReq); err != nil {
		t.Fatalf("rpc.ServeRequest: %v", err)
	}
	if codecReq.reply != 7 {
		t.Fatalf("rpc.ServeRequest reply = %d, want 7", codecReq.reply)
	}

	codecLoop := newOneShotCodec("Arith.Add", &Args{A: 5, B: 6})
	rpc.ServeCodec(codecLoop)
	if codecLoop.reply != 11 {
		t.Fatalf("rpc.ServeCodec reply = %d, want 11", codecLoop.reply)
	}

	sconn, cconn := net.Pipe()
	go rpc.ServeConn(sconn)
	cliConn := rpc.NewClient(cconn)
	var replyConn int
	if err := cliConn.Call("Arith.Add", &Args{A: 10, B: 15}, &replyConn); err != nil {
		t.Fatalf("Call via rpc.ServeConn: %v", err)
	}
	if replyConn != 25 {
		t.Fatalf("rpc.ServeConn reply = %d, want 25", replyConn)
	}
	_ = cliConn.Close()
	_ = cconn.Close()
	_ = sconn.Close()

	sacpt, cacpt := net.Pipe()
	acceptDone := make(chan struct{})
	go func() {
		rpc.Accept(&oneConnListener{conn: sacpt})
		close(acceptDone)
	}()
	cliAcpt := rpc.NewClient(cacpt)
	var replyAcpt int
	if err := cliAcpt.Call("Arith.Add", &Args{A: 8, B: 9}, &replyAcpt); err != nil {
		t.Fatalf("Call via rpc.Accept: %v", err)
	}
	if replyAcpt != 17 {
		t.Fatalf("rpc.Accept reply = %d, want 17", replyAcpt)
	}
	_ = cliAcpt.Close()
	_ = cacpt.Close()
	_ = sacpt.Close()
	<-acceptDone

	var _ rpc.ClientCodec
	var _ rpc.ServerCodec
}

func TestDialHTTPAndNewClientWithCodec(t *testing.T) {
	srv := rpc.NewServer()
	if err := srv.RegisterName("Arith", new(Arith)); err != nil {
		t.Fatalf("RegisterName: %v", err)
	}

	// Raw TCP loopback via rpc.Dial.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go srv.Accept(ln)

	client, err := rpc.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("rpc.Dial: %v", err)
	}
	var reply int
	if err := client.Call("Arith.Add", &Args{A: 10, B: 20}, &reply); err != nil || reply != 30 {
		t.Fatalf("Dial Call = %d, %v", reply, err)
	}
	_ = client.Close()

	// HTTP loopback via rpc.DialHTTP and rpc.DialHTTPPath.
	customPath := "/_custom_rpc_path_" + strings.ReplaceAll(t.Name(), "/", "_")
	mux := http.NewServeMux()
	mux.Handle(rpc.DefaultRPCPath, srv)
	mux.Handle(customPath, srv)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	hc, err := rpc.DialHTTP("tcp", addr)
	if err != nil {
		t.Fatalf("rpc.DialHTTP: %v", err)
	}
	reply = 0
	if err := hc.Call("Arith.Add", &Args{A: 7, B: 8}, &reply); err != nil || reply != 15 {
		t.Fatalf("DialHTTP Call = %d, %v", reply, err)
	}
	_ = hc.Close()

	hcPath, err := rpc.DialHTTPPath("tcp", addr, customPath)
	if err != nil {
		t.Fatalf("rpc.DialHTTPPath: %v", err)
	}
	reply = 0
	if err := hcPath.Call("Arith.Add", &Args{A: 9, B: 11}, &reply); err != nil || reply != 20 {
		t.Fatalf("DialHTTPPath Call = %d, %v", reply, err)
	}
	_ = hcPath.Close()

	// Custom ClientCodec path via NewClientWithCodec.
	sconn, cconn := net.Pipe()
	defer sconn.Close()
	defer cconn.Close()
	cc := rpc.NewClientWithCodec(&stubClientCodec{closeFn: cconn.Close})
	_ = cc.Close()
}

type stubClientCodec struct {
	closeFn func() error
}

func (s *stubClientCodec) WriteRequest(*rpc.Request, any) error   { return io.EOF }
func (s *stubClientCodec) ReadResponseHeader(*rpc.Response) error { return io.EOF }
func (s *stubClientCodec) ReadResponseBody(any) error             { return nil }
func (s *stubClientCodec) Close() error                           { return s.closeFn() }

func TestServerServeRequestAndServeCodec(t *testing.T) {
	srv := rpc.NewServer()
	if err := srv.RegisterName("Arith", new(Arith)); err != nil {
		t.Fatalf("RegisterName: %v", err)
	}

	codecReq := newOneShotCodec("Arith.Add", &Args{A: 20, B: 22})
	if err := srv.ServeRequest(codecReq); err != nil {
		t.Fatalf("ServeRequest: %v", err)
	}
	if codecReq.reply != 42 {
		t.Fatalf("ServeRequest reply = %d, want 42", codecReq.reply)
	}

	codecLoop := newOneShotCodec("Arith.Add", &Args{A: 4, B: 7})
	srv.ServeCodec(codecLoop)
	if codecLoop.reply != 11 {
		t.Fatalf("ServeCodec reply = %d, want 11", codecLoop.reply)
	}
}

func TestServerAccept(t *testing.T) {
	srv := rpc.NewServer()
	if err := srv.Register(new(Arith)); err != nil {
		t.Fatalf("Register: %v", err)
	}

	sconn, cconn := net.Pipe()
	defer sconn.Close()
	defer cconn.Close()

	done := make(chan struct{})
	go func() {
		srv.Accept(&oneConnListener{conn: sconn})
		close(done)
	}()

	client := rpc.NewClient(cconn)
	defer client.Close()
	var reply int
	if err := client.Call("Arith.Add", &Args{A: 5, B: 6}, &reply); err != nil {
		t.Fatalf("Call via Accept: %v", err)
	}
	if reply != 11 {
		t.Fatalf("reply = %d, want 11", reply)
	}
	if err := client.Close(); err != nil && err != rpc.ErrShutdown {
		t.Fatalf("second Close: %v", err)
	}
	<-done
}

func TestServerServeHTTPAndHandleHTTP(t *testing.T) {
	srv := rpc.NewServer()
	if err := srv.RegisterName("Arith", new(Arith)); err != nil {
		t.Fatalf("RegisterName: %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/_rpc", nil)
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("ServeHTTP GET status = %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}

	rpcPath := "/_llgo_rpc_" + strings.ReplaceAll(t.Name(), "/", "_")
	debugPath := "/_llgo_rpc_debug_" + strings.ReplaceAll(t.Name(), "/", "_")
	srv.HandleHTTP(rpcPath, debugPath)

	rrRPC := httptest.NewRecorder()
	reqRPC := httptest.NewRequest(http.MethodGet, "http://example.com"+rpcPath, nil)
	http.DefaultServeMux.ServeHTTP(rrRPC, reqRPC)
	if rrRPC.Code != http.StatusMethodNotAllowed {
		t.Fatalf("default mux rpc path status = %d, want %d", rrRPC.Code, http.StatusMethodNotAllowed)
	}

	rrDebug := httptest.NewRecorder()
	reqDebug := httptest.NewRequest(http.MethodGet, "http://example.com"+debugPath, nil)
	http.DefaultServeMux.ServeHTTP(rrDebug, reqDebug)
	if rrDebug.Code != http.StatusOK {
		t.Fatalf("default mux debug path status = %d, want %d", rrDebug.Code, http.StatusOK)
	}
}

type oneShotCodec struct {
	method string
	args   *Args

	served bool
	reply  int
}

func newOneShotCodec(method string, args *Args) *oneShotCodec {
	return &oneShotCodec{method: method, args: args}
}

func (c *oneShotCodec) ReadRequestHeader(r *rpc.Request) error {
	if c.served {
		return io.EOF
	}
	c.served = true
	r.ServiceMethod = c.method
	r.Seq = 1
	return nil
}

func (c *oneShotCodec) ReadRequestBody(v any) error {
	if v == nil {
		return nil
	}
	p, ok := v.(*Args)
	if !ok {
		return nil
	}
	*p = *c.args
	return nil
}

func (c *oneShotCodec) WriteResponse(_ *rpc.Response, v any) error {
	if v == nil {
		c.reply = 0
		return nil
	}
	if p, ok := v.(*int); ok {
		c.reply = *p
	}
	return nil
}

func (c *oneShotCodec) Close() error { return nil }

type oneConnListener struct {
	conn net.Conn
	used bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.used {
		return nil, io.EOF
	}
	l.used = true
	return l.conn, nil
}

func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return dummyAddr("rpc-test") }

type dummyAddr string

func (a dummyAddr) Network() string { return "test" }
func (a dummyAddr) String() string  { return string(a) }
