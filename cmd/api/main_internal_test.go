package main

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mshumayl/cidr-checkr/internal/api"
)

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func TestParseConfig(t *testing.T) {
	t.Parallel()

	def := api.DefaultConfig()
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want config
	}{
		{"defaults", nil, nil, config{port: 8080, api: def}},
		{"PORT from env", nil, map[string]string{"PORT": "9090"}, config{port: 9090, api: def}},
		{"flag beats env", []string{"-port", "7070"}, map[string]string{"PORT": "9090"}, config{port: 7070, api: def}},
		{"zero port", []string{"-port", "0"}, nil, config{port: 0, api: def}},
		{
			"limits",
			[]string{"-max-body-bytes", "100", "-max-cidrs", "5", "-max-legacy-overlaps", "7"},
			nil,
			config{port: 8080, api: api.Config{MaxBodyBytes: 100, MaxCIDRs: 5, MaxLegacyOverlaps: 7}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseConfig(tt.args, env(tt.env), io.Discard)
			if err != nil {
				t.Fatalf("parseConfig: %v", err)
			}
			if got != tt.want {
				t.Errorf("parseConfig = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseConfigErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"PORT not a number", nil, map[string]string{"PORT": "http"}, `invalid PORT "http"`},
		{"port too large", []string{"-port", "65536"}, nil, "between 0 and 65535"},
		{"negative port", []string{"-port", "-1"}, nil, "between 0 and 65535"},
		{"unknown flag", []string{"-nope"}, nil, "parse flags"},
		{"extra argument", []string{"serve"}, nil, "unexpected arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseConfig(tt.args, env(tt.env), io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("parseConfig error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestRunFailsFastOnBadLimits(t *testing.T) {
	t.Parallel()

	err := run(t.Context(), []string{"-port", "0", "-max-cidrs", "1"}, env(nil), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "max CIDRs") {
		t.Errorf("run error = %v, want a max CIDRs config error", err)
	}
}

func TestRunFailsFastWhenPortInUse(t *testing.T) {
	t.Parallel()

	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	})
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address type %T", l.Addr())
	}
	port := strconv.Itoa(addr.Port)

	err = run(t.Context(), []string{"-port", port}, env(nil), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Errorf("run error = %v, want a listen error", err)
	}
}

func TestRunShutsDownOnCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"-port", "0"}, env(nil), io.Discard) }()
	time.Sleep(100 * time.Millisecond) // let it start serving
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned %v after cancel, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after cancel")
	}
}
