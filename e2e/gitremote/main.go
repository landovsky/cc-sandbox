// e2e/gitremote is a throwaway HTTPS git remote on loopback for e2e/07-workday (C25, direct mode).
//
// Why it exists: hostd pushes only over https or ssh (gitship pins the transports), so a file:// remote cannot
// stand in for GitHub in direct mode. This serves ONE bare repo through `git http-backend` (smart HTTP, push
// enabled) over TLS on 127.0.0.1, using the Go standard library's built-in loopback test certificate
// (net/http/httptest), so no key is generated anywhere. The certificate is written out for the owner's scratch
// git config (http.sslCAInfo). The session's origin is the real https://github.com/landovsky/kopernici-web URL
// (gitship accepts only GitHub origins); a url.<this>.insteadOf in that scratch config maps it here. What keeps
// GitHub out: e2e/07-workday starts hostd only if that mapping resolves here (checked the way gitship runs git),
// and the owner env hostd hands git holds no credential, so a lost mapping would fail at GitHub's auth.
//
// Usage:
//
//	go run ./e2e/gitremote --repo BARE.git --cert-out CERT.pem --url-file FILE [--log FILE]
//
// Serves https://127.0.0.1:<port>/<basename of BARE.git>; writes that URL to --url-file once listening (the
// e2e waits for it); logs every request (method, path, status) to --log; runs until killed. --help starts nothing.
package main

import (
	"encoding/pem"
	"flag"
	"fmt"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

func main() {
	repo := flag.String("repo", "", "bare repository to serve (required)")
	certOut := flag.String("cert-out", "", "write the server's certificate (PEM) here, for http.sslCAInfo (required)")
	urlFile := flag.String("url-file", "", "write the repo's https URL here once listening (required)")
	logFile := flag.String("log", os.DevNull, "append one line per request: method path status")
	flag.Parse()
	if *repo == "" || *certOut == "" || *urlFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	abs, err := filepath.Abs(*repo)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	name := filepath.Base(abs)
	lf, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var mu sync.Mutex
	backend := &cgi.Handler{Path: "git", Args: []string{"http-backend"}, Env: []string{
		"GIT_PROJECT_ROOT=" + filepath.Dir(abs), "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=e2e"},
		InheritEnv: []string{"PATH", "HOME"}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &status{ResponseWriter: w, code: 200}
		if r.URL.Path != "/"+name && !strings.HasPrefix(r.URL.Path, "/"+name+"/") {
			http.NotFound(rec, r)
		} else {
			backend.ServeHTTP(rec, r)
		}
		mu.Lock()
		fmt.Fprintf(lf, "%s %s?%s %d\n", r.Method, r.URL.Path, r.URL.RawQuery, rec.code)
		mu.Unlock()
	})
	if p, err := lookGit(); err == nil {
		backend.Path = p
	}
	srv := httptest.NewTLSServer(h)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(*certOut, cert, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tmp := *urlFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(srv.URL+"/"+name+"\n"), 0o644); err != nil || os.Rename(tmp, *urlFile) != nil {
		fmt.Fprintln(os.Stderr, "cannot write", *urlFile)
		os.Exit(1)
	}
	select {}
}

type status struct {
	http.ResponseWriter
	code int
}

func (s *status) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

func lookGit() (string, error) {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(d, "git")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}
