// Package api serves the cidr-checkr HTTP API.
package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

// Config holds the request limits of a [Server].
type Config struct {
	MaxBodyBytes int64 // largest accepted request body
	MaxCIDRs     int   // most CIDRs accepted in one request
	MaxOverlaps  int   // most overlaps one response may report
}

// DefaultConfig returns the limits used when none are configured.
func DefaultConfig() Config {
	return Config{MaxBodyBytes: 1 << 20, MaxCIDRs: 10_000, MaxOverlaps: 100_000}
}

// minCIDRs is the fewest CIDRs an analyze request may contain.
const minCIDRs = 2

func (c Config) validate() error {
	if c.MaxBodyBytes <= 0 {
		return fmt.Errorf("max body bytes must be positive, got %d", c.MaxBodyBytes)
	}
	if c.MaxCIDRs < minCIDRs {
		return fmt.Errorf("max CIDRs must be at least %d, got %d", minCIDRs, c.MaxCIDRs)
	}
	if c.MaxOverlaps <= 0 {
		return fmt.Errorf("max overlaps must be positive, got %d", c.MaxOverlaps)
	}
	return nil
}

// Server is the HTTP handler for the API.
type Server struct {
	cfg     Config
	logger  *slog.Logger
	handler http.Handler
}

// NewServer returns a Server with the given limits. It fails if cfg is
// invalid or logger is nil, so misconfiguration stops the program at startup.
func NewServer(cfg Config, logger *slog.Logger) (*Server, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if logger == nil {
		return nil, errors.New("nil logger")
	}

	s := &Server{cfg: cfg, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/analyze", s.handleAnalyze)
	// Other methods get a JSON 405; the method-specific pattern above wins for POST.
	mux.HandleFunc("/api/v1/analyze", s.handleAnalyzeMethodNotAllowed)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	// Matches every method so the handler can keep its own 405 response.
	mux.HandleFunc("/api/analyze-cidrs", s.handleLegacyAnalyze)

	// limitBody is outermost so http.MaxBytesReader sees the real
	// ResponseWriter and can close the connection after an oversized body.
	s.handler = limitBody(cfg.MaxBodyBytes, logRequests(logger, recoverPanics(logger, mux)))
	return s, nil
}

// handleHealth reports that the process is up and serving.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, r, http.StatusOK, map[string]string{"status": "ok"})
}

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}
