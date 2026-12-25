package main

import (
	"github.com/tenint/tenint/internal/fixturebridge"
	"log/slog"
	"net/http"
	"os"
	"time"
)

func main() {
	token, cert, key := os.Getenv("TENINT_BRIDGE_TOKEN"), os.Getenv("TENINT_BRIDGE_CERT"), os.Getenv("TENINT_BRIDGE_KEY")
	if token == "" || cert == "" || key == "" {
		slog.Error("set TENINT_BRIDGE_TOKEN, TENINT_BRIDGE_CERT and TENINT_BRIDGE_KEY")
		os.Exit(2)
	}
	addr := os.Getenv("TENINT_BRIDGE_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9443"
	}
	server := &http.Server{Addr: addr, Handler: fixturebridge.Handler(token), ReadHeaderTimeout: 5 * time.Second}
	slog.Info("fixture bridge listening", "address", addr)
	if err := server.ListenAndServeTLS(cert, key); err != nil {
		slog.Error("fixture bridge failed")
		os.Exit(3)
	}
}
