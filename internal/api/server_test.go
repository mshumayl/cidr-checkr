package api_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mshumayl/cidr-checkr/internal/api"
)

func TestNewServerRejectsBadConfig(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)
	tests := []struct {
		name   string
		cfg    api.Config
		logger *slog.Logger
		want   string
	}{
		{"zero body limit", api.Config{MaxBodyBytes: 0, MaxCIDRs: 10}, logger, "max body bytes"},
		{"negative body limit", api.Config{MaxBodyBytes: -1, MaxCIDRs: 10}, logger, "max body bytes"},
		{"CIDR limit below two", api.Config{MaxBodyBytes: 1, MaxCIDRs: 1}, logger, "max CIDRs"},
		{"nil logger", api.DefaultConfig(), nil, "nil logger"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := api.NewServer(tt.cfg, tt.logger)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("NewServer error = %v, want one mentioning %q", err, tt.want)
			}
			if srv != nil {
				t.Error("NewServer returned a server alongside an error")
			}
		})
	}
}

func TestConfigLimitsApply(t *testing.T) {
	t.Parallel()

	srv, err := api.NewServer(api.Config{MaxBodyBytes: 64, MaxCIDRs: 2}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, body string
		want       int
	}{
		{"within limits", `{"cidrs":["10.0.0.0/8","11.0.0.0/8"]}`, http.StatusOK},
		{"too many CIDRs", `{"cidrs":["10.0.0.0/8","11.0.0.0/8","12.0.0.0/8"]}`, http.StatusBadRequest},
		{"body over limit", `{"cidrs":["10.0.0.0/8","11.0.0.0/8"],"pad":"` + strings.Repeat("x", 64) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/analyze-cidrs", strings.NewReader(tt.body)))
			if w.Code != tt.want {
				t.Errorf("status = %d, want %d; body %q", w.Code, tt.want, w.Body)
			}
		})
	}
}

func TestRecoverPanics(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	h := api.RecoverPanics(slog.New(slog.NewTextHandler(&logs, nil)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", w.Code)
	}
	if !strings.Contains(logs.String(), "boom") {
		t.Errorf("panic not logged; logs: %q", logs.String())
	}
}

func TestRecoverPanicsReraisesAbort(t *testing.T) {
	t.Parallel()

	h := api.RecoverPanics(slog.New(slog.DiscardHandler), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer func() {
		err, ok := recover().(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("recovered %v, want http.ErrAbortHandler", err)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))
}
