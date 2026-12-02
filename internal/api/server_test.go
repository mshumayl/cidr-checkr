package api_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
		{"zero body limit", api.Config{MaxBodyBytes: 0, MaxCIDRs: 10, MaxOverlaps: 1}, logger, "max body bytes"},
		{"negative body limit", api.Config{MaxBodyBytes: -1, MaxCIDRs: 10, MaxOverlaps: 1}, logger, "max body bytes"},
		{"CIDR limit below two", api.Config{MaxBodyBytes: 1, MaxCIDRs: 1, MaxOverlaps: 1}, logger, "max CIDRs"},
		{"zero overlap limit", api.Config{MaxBodyBytes: 1, MaxCIDRs: 2, MaxOverlaps: 0}, logger, "max overlaps"},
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

	srv, err := api.NewServer(api.Config{MaxBodyBytes: 128, MaxCIDRs: 3, MaxOverlaps: 1}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, body string
		want       int
	}{
		{"within limits", `{"cidrs":["10.0.0.0/8","10.0.0.0/9","11.0.0.0/8"]}`, http.StatusOK},
		{"too many CIDRs", `{"cidrs":["10.0.0.0/8","11.0.0.0/8","12.0.0.0/8","13.0.0.0/8"]}`, http.StatusBadRequest},
		{"too many overlaps", `{"cidrs":["10.0.0.0/8","10.0.0.0/9","10.0.0.0/10"]}`, http.StatusUnprocessableEntity},
		{"body over limit", `{"cidrs":["10.0.0.0/8","11.0.0.0/8"],"pad":"` + strings.Repeat("x", 128) + `"}`, http.StatusRequestEntityTooLarge},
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

// TestDefaultLimitsBoundWorstCase sends an overlap-heavy request that fits the
// default limits: a 115-block nested IPv6 chain plus distinct /128 leaves inside
// its innermost block, so every leaf has 115 ancestors (over 1.1M overlaps).
// Without the overlap cap this produced a response of about 185 MB.
func TestDefaultLimitsBoundWorstCase(t *testing.T) {
	t.Parallel()

	cfg := api.DefaultConfig()
	srv, err := api.NewServer(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	const chain = 115
	cidrs := make([]string, 0, cfg.MaxCIDRs)
	for bits := range chain {
		cidrs = append(cidrs, fmt.Sprintf("::/%d", bits))
	}
	for i := 0; len(cidrs) < cfg.MaxCIDRs; i++ {
		cidrs = append(cidrs, fmt.Sprintf("::%x/128", i))
	}
	body, err := json.Marshal(map[string][]string{"cidrs": cidrs})
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/analyze", bytes.NewReader(body)))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"too_many_overlaps"`) {
		t.Errorf("status = %d, body %.200q; want 422 too_many_overlaps", w.Code, w.Body)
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
