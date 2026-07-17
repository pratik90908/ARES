package oob

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Server is a local HTTP collaborator that records hits by token path.
type Server struct {
	Store   *Store
	Addr    string // e.g. ":8089" or "127.0.0.1:8089"
	BaseURL string // public URL agents should use, e.g. http://127.0.0.1:8089

	mu  sync.Mutex
	srv *http.Server
	ln  net.Listener
}

// ListenAndServe starts the OOB HTTP server (blocking).
func (s *Server) ListenAndServe(ctx context.Context) error {
	if s.Addr == "" {
		s.Addr = "127.0.0.1:0"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	if s.BaseURL == "" {
		s.BaseURL = "http://" + ln.Addr().String()
	}
	if s.Store != nil {
		s.Store.BaseURL = strings.TrimRight(s.BaseURL, "/")
	}
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.srv.Serve(ln)
	}()
	// non-blocking: caller prints BaseURL via ActualBaseURL after start
	select {
	case <-ctx.Done():
		shctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shctx)
		return ctx.Err()
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

// ActualBaseURL returns the bound base URL.
func (s *Server) ActualBaseURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.BaseURL
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	// path: /{token} or /{token}/...
	path := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.SplitN(path, "/", 2)
	token := parts[0]
	if token == "" || token == "healthz" {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ares-oob-ok"))
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	_ = r.Body.Close()
	hit := Hit{
		At:      time.Now().UTC(),
		Source:  r.RemoteAddr,
		Payload: string(body),
		Meta: map[string]string{
			"method": r.Method,
			"path":   r.URL.Path,
			"query":  r.URL.RawQuery,
			"ua":     r.UserAgent(),
			"host":   r.Host,
		},
	}
	if s.Store != nil {
		// try by token string
		if err := s.Store.RecordHit(r.Context(), token, hit); err != nil {
			// also try if client used full id
			_ = err
		}
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(200)
	_, _ = fmt.Fprintf(w, "ares-oob-hit %s\n", token)
}
