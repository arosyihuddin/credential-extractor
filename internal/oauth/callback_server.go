package oauth

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/router-for-me/credential-extractor/internal/utils"
)

// CallbackResult holds the result of an OAuth callback
type CallbackResult struct {
	Code  string
	State string
	Error string
}

// CallbackServer manages a local HTTP server for OAuth callbacks
type CallbackServer struct {
	server     *http.Server
	port       int
	resultChan chan *CallbackResult
	errorChan  chan error
	mu         sync.Mutex
	running    bool
	listener   net.Listener
}

// NewCallbackServer creates a new OAuth callback server
func NewCallbackServer(port int) *CallbackServer {
	return &CallbackServer{
		port:       port,
		resultChan: make(chan *CallbackResult, 1),
		errorChan:  make(chan error, 1),
	}
}

// Start starts the callback server
func (cs *CallbackServer) Start() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	if cs.running {
		return fmt.Errorf("callback server already running")
	}

	// Create listener
	listener, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", cs.port))
	if err != nil {
		return fmt.Errorf("failed to start callback server: %w", err)
	}
	cs.listener = listener

	// Get actual port (in case port was 0)
	cs.port = listener.Addr().(*net.TCPAddr).Port

	// Create HTTP server
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2callback", cs.handleCallback)
	mux.HandleFunc("/callback", cs.handleCallback)
	mux.HandleFunc("/auth/callback", cs.handleCallback)
	mux.HandleFunc("/oauth-callback", cs.handleCallback)

	cs.server = &http.Server{
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	cs.running = true

	// Start server in background
	go func() {
		if err := cs.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			cs.errorChan <- fmt.Errorf("callback server error: %w", err)
		}
	}()

	utils.GetLogger().Infof("OAuth callback server started on port %d", cs.port)
	return nil
}

// handleCallback handles the OAuth callback request
func (cs *CallbackServer) handleCallback(w http.ResponseWriter, r *http.Request) {
	utils.GetLogger().Debugf("Received OAuth callback: %s", r.URL.String())

	// Parse query parameters
	query := r.URL.Query()
	code := query.Get("code")
	state := query.Get("state")
	errorParam := query.Get("error")

	result := &CallbackResult{
		Code:  code,
		State: state,
		Error: errorParam,
	}

	// Send result to channel (non-blocking)
	select {
	case cs.resultChan <- result:
	default:
		utils.GetLogger().Warn("Result channel full, dropping callback result")
	}

	// Send success response
	w.Header().Set("Content-Type", "text/html")
	if errorParam != "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head><title>Authentication Failed</title></head>
<body>
	<h1>Authentication Failed</h1>
	<p>Error: %s</p>
	<p>You can close this window.</p>
</body>
</html>`, errorParam)
	} else {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `
<!DOCTYPE html>
<html>
<head><title>Authentication Successful</title></head>
<body>
	<h1>Authentication Successful!</h1>
	<p>You can close this window and return to the terminal.</p>
	<script>window.close();</script>
</body>
</html>`)
	}
}

// WaitForCallback waits for an OAuth callback with timeout
func (cs *CallbackServer) WaitForCallback(timeout time.Duration) (*CallbackResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	select {
	case result := <-cs.resultChan:
		if result.Error != "" {
			return nil, fmt.Errorf("OAuth error: %s", result.Error)
		}
		if result.Code == "" {
			return nil, fmt.Errorf("no authorization code received")
		}
		return result, nil

	case err := <-cs.errorChan:
		return nil, err

	case <-ctx.Done():
		return nil, fmt.Errorf("timeout waiting for OAuth callback")
	}
}

// Stop stops the callback server
func (cs *CallbackServer) Stop() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	if !cs.running {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := cs.server.Shutdown(ctx); err != nil {
		utils.GetLogger().Errorf("Error shutting down callback server: %v", err)
		return err
	}

	cs.running = false
	utils.GetLogger().Info("OAuth callback server stopped")
	return nil
}

// GetPort returns the port the server is listening on
func (cs *CallbackServer) GetPort() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.port
}

// GetCallbackURL returns the full callback URL
func (cs *CallbackServer) GetCallbackURL(path string) string {
	if path == "" {
		path = "/oauth2callback"
	}
	return fmt.Sprintf("http://localhost:%d%s", cs.GetPort(), path)
}
