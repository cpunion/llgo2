package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
)

type HealthResp struct {
	OK      bool   `json:"ok"`
	Service string `json:"service"`
	Path    string `json:"path"`
}

func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(HealthResp{
			OK:      true,
			Service: "llgo2-http-json",
			Path:    r.URL.Path,
		})
	})
	return mux
}

func main() {
	serveAddr := flag.String("serve", "", "listen address (e.g. :8080); empty runs a self-test loopback request")
	flag.Parse()

	if *serveAddr != "" {
		fmt.Printf("listening on %s\n", *serveAddr)
		if err := http.ListenAndServe(*serveAddr, newHandler()); err != nil {
			panic(err)
		}
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: newHandler()}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/health")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	var body HealthResp
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		panic(err)
	}
	fmt.Printf("status=%d ok=%t service=%s path=%s\n", resp.StatusCode, body.OK, body.Service, body.Path)
}
