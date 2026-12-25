package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tenint/tenint/internal/chatwootbridge"
)

func main() {
	address := os.Getenv("TENINT_CHATWOOT_BRIDGE_LISTEN")
	if address == "" {
		address = "127.0.0.1:9444"
	}
	cert, key := os.Getenv("TENINT_CHATWOOT_BRIDGE_CERT"), os.Getenv("TENINT_CHATWOOT_BRIDGE_KEY")
	token, dsn, issuer := os.Getenv("TENINT_CHATWOOT_BRIDGE_TOKEN"), os.Getenv("TENINT_CHATWOOT_DSN"), os.Getenv("TENINT_CHATWOOT_ISSUER")
	if cert == "" || key == "" || token == "" || dsn == "" || issuer == "" {
		slog.Error("missing Chatwoot bridge configuration")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		slog.Error("Chatwoot database unavailable")
		os.Exit(3)
	}
	defer pool.Close()
	server := &http.Server{Addr: address, Handler: chatwootbridge.Handler{Store: &chatwootbridge.SQLStore{Pool: pool, Issuer: issuer}, Token: token}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	slog.Info("Chatwoot bridge listening", "address", address)
	if err = server.ListenAndServeTLS(cert, key); err != nil {
		slog.Error("Chatwoot bridge stopped")
		os.Exit(3)
	}
}
