package bridge

import (
	"context"
	"encoding/json"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBridgeContractAndMixedTenantRecheck(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer service-secret" {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "ready": true})
		case "/v1/membership":
			_ = json.NewEncoder(w).Encode(core.Membership{Role: "requester", Ceiling: core.Own})
		case "/v1/search":
			_ = json.NewEncoder(w).Encode([]core.Row[core.Summary]{{Tenant: "foreign", Requester: "alice", TicketID: "T1", Data: core.Summary{ID: "T1", Subject: "Import", Status: "open"}}})
		default:
			_ = json.NewEncoder(w).Encode(nil)
		}
	}))
	defer server.Close()
	adapter, e := New(config.Adapter{Type: "bridge", BaseURL: server.URL}, "service-secret")
	if e != nil {
		t.Fatal(e)
	}
	adapter.client = server.Client()
	ctx := context.Background()
	if e = adapter.Check(ctx); e != nil {
		t.Fatal(e)
	}
	p := core.Principal{Issuer: "fixture", Subject: "alice", Tenant: "acme"}
	m, e := adapter.Membership(ctx, p)
	if e != nil || m.Role != "requester" {
		t.Fatal(m, e)
	}
	scope := core.Context{Principal: p, Visibility: core.Own}
	rows, e := adapter.Search(ctx, scope, "Import")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = core.ProjectSearch(scope, rows); e == nil {
		t.Fatal("mixed tenant bridge result passed projection")
	}
}

func TestBridgeMalformedAndUnavailableFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"duplicate key", `[{"tenant":"acme","tenant":"beta"}]`, 200},
		{"unknown field", `[{"tenant":"acme","requester":"alice","ticketId":"T1","data":{"id":"T1","subject":"Import","status":"open","privateNote":"secret"}}]`, 200},
		{"null search", `null`, 200},
		{"backend outage", ``, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			adapter, e := New(config.Adapter{Type: "bridge", BaseURL: server.URL}, "service-secret")
			if e != nil {
				t.Fatal(e)
			}
			adapter.client = server.Client()
			p := core.Principal{Issuer: "fixture", Subject: "alice", Tenant: "acme"}
			rows, e := adapter.Search(context.Background(), core.Context{Principal: p, Visibility: core.Own}, "Import")
			if e == nil || len(rows) != 0 {
				t.Fatalf("unsafe result accepted: %+v %v", rows, e)
			}
		})
	}
}
