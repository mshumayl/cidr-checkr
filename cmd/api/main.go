// Command api runs the cidr-checkr HTTP API server.
//
// Usage:
//
//	api [-port N] [-max-body-bytes N] [-max-cidrs N] [-max-legacy-overlaps N]
//
// The port defaults to $PORT, then 8080. All configuration is validated, and
// the port is bound, before the server starts; any problem exits with status 1.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/mshumayl/cidr-checkr/internal/api"
)

const (
	defaultPort     = 8080
	shutdownTimeout = 10 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Getenv, os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "api:", err)
		os.Exit(1)
	}
}

type config struct {
	port int
	api  api.Config
}

// parseConfig reads flags from args and defaults from the environment.
// Flags take precedence over environment variables.
func parseConfig(args []string, getenv func(string) string, output io.Writer) (config, error) {
	port := defaultPort
	if v := getenv("PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return config{}, fmt.Errorf("invalid PORT %q: not a number", v)
		}
		port = p
	}

	limits := api.DefaultConfig()
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.IntVar(&port, "port", port, "port to listen on, 0 for any free port (default $PORT, then 8080)")
	fs.Int64Var(&limits.MaxBodyBytes, "max-body-bytes", limits.MaxBodyBytes, "largest accepted request body, in bytes")
	fs.IntVar(&limits.MaxCIDRs, "max-cidrs", limits.MaxCIDRs, "most CIDRs accepted in one request")
	fs.IntVar(&limits.MaxLegacyOverlaps, "max-legacy-overlaps", limits.MaxLegacyOverlaps, "most overlapping pairs the legacy route lists")
	if err := fs.Parse(args); err != nil {
		return config{}, fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %q", fs.Args())
	}
	if port < 0 || port > 65535 {
		return config{}, fmt.Errorf("port must be between 0 and 65535, got %d", port)
	}
	return config{port: port, api: limits}, nil
}

// run serves the API until ctx is cancelled. Every startup problem (config,
// server construction, binding the port) is returned before serving begins.
func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	cfg, err := parseConfig(args, getenv, stderr)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	handler, err := api.NewServer(cfg.api, logger)
	if err != nil {
		return fmt.Errorf("create server: %w", err)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort("", strconv.Itoa(cfg.port)))
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(listener) }()
	logger.InfoContext(ctx, "server started", slog.String("addr", listener.Addr().String()))

	select {
	case err := <-serveErr:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	logger.InfoContext(ctx, "shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
