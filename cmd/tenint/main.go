package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"github.com/tenint/tenint/internal/adapters/bridge"
	"github.com/tenint/tenint/internal/adapters/postgres"
	"github.com/tenint/tenint/internal/audit"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"github.com/tenint/tenint/internal/gateway"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() { os.Exit(run()) }
func run() int {
	if len(os.Args) < 2 {
		usage()
		return 2
	}
	command := os.Args[1]
	if command == "report" {
		flags := flag.NewFlagSet("report", flag.ContinueOnError)
		input := flags.String("input", "", "audit directory")
		output := flags.String("output", "", "HTML output")
		if flags.Parse(os.Args[2:]) != nil || *input == "" || *output == "" {
			usage()
			return 2
		}
		count, e := audit.Report(*input, *output)
		if e != nil {
			fmt.Fprintln(os.Stderr, "Invalid audit input")
			return 2
		}
		fmt.Printf("Validated %d events\n", count)
		return 0
	}
	if command != "check" && command != "serve" {
		usage()
		return 2
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	path := flags.String("config", "tenint.json", "configuration path")
	tokenStdin := flags.Bool("token-stdin", false, "verify one sample access token from stdin")
	if flags.Parse(os.Args[2:]) != nil {
		return 2
	}
	loaded, e := config.Load(*path)
	if e != nil {
		fmt.Fprintln(os.Stderr, "configuration: FAIL - check JSON, policy and named environment variables")
		return 2
	}
	var adapter core.Adapter
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if loaded.Config.Adapter.Type == "bridge" {
		adapter, e = bridge.New(loaded.Config.Adapter, loaded.BackendSecret)
	} else {
		adapter, e = postgres.New(ctx, loaded.BackendSecret)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "backend: FAIL - verify connection settings")
		return 3
	}
	defer adapter.Close()
	sink, e := audit.New(loaded.AuditKey, loaded.AuditDirectory)
	if e != nil {
		fmt.Fprintln(os.Stderr, "configuration: FAIL - audit key must decode to 32 bytes")
		return 2
	}
	server := gateway.NewServer(loaded, adapter, sink)
	if e = server.Check(ctx); e != nil {
		fmt.Fprintln(os.Stderr, "dependencies: FAIL - verify issuer, JWKS, backend and audit sink")
		return 3
	}
	if command == "check" {
		mapping := "UNTESTED (no sample token supplied)"
		if *tokenStdin {
			sampleCtx, sampleCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer sampleCancel()
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
			if err != nil || len(raw) == 0 || len(raw) >= 64<<10 {
				fmt.Fprintln(os.Stderr, "token mapping: FAIL")
				return 3
			}
			p, reason := server.Auth.Verify(sampleCtx, "Bearer "+string(bytes.TrimSpace(raw)))
			if reason != "" {
				fmt.Fprintln(os.Stderr, "token mapping: FAIL")
				return 3
			}
			err = adapter.WithRequest(sampleCtx, p, func(bound core.Adapter) error {
				m, e := bound.Membership(sampleCtx, p)
				if e != nil {
					return e
				}
				if _, ok := core.Authorize(loaded.Policy, m, ""); !ok {
					return core.ErrNotFound
				}
				return nil
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "membership: FAIL")
				return 3
			}
			mapping = "PASS"
		}
		fmt.Println("configuration: PASS\nissuer and signing keys: PASS\nbackend: PASS\naudit sink: PASS\ntoken mapping: " + mapping)
		return 0
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	httpServer := &http.Server{Addr: "127.0.0.1:8787", Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
	ctxStop, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctxStop.Done():
				return
			case <-ticker.C:
				checkCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if server.Check(checkCtx) != nil {
					logger.Error("readiness check failed")
				}
				cancel()
			}
		}
	}()
	go func() {
		<-ctxStop.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	logger.Info("Tenint listening", "address", "127.0.0.1:8787")
	if e = httpServer.ListenAndServe(); e != nil && e != http.ErrServerClosed {
		logger.Error("HTTP server failed")
		return 3
	}
	return 0
}
func usage() {
	fmt.Fprintln(os.Stderr, "Usage: tenint check|serve [--config tenint.json] or tenint report --input logs --output report.html")
}
