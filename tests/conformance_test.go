package tests

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/tenint/tenint/internal/adapters/bridge"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"github.com/tenint/tenint/internal/fixturebridge"
)

type conformanceIDs struct{ issuer, own, peer, foreign, reply string }

// These labels are expectations independent of either adapter implementation.
func runAdapterConformance(t *testing.T, adapter core.Adapter, ids conformanceIDs) {
	t.Helper()
	ctx := context.Background()
	alice := core.Principal{Issuer: ids.issuer, Subject: "alice", Tenant: "acme"}
	admin := core.Principal{Issuer: ids.issuer, Subject: "admin", Tenant: "acme"}
	policy := core.Policy{Version: 1, Revision: "matrix-1", Roles: map[string]core.Role{
		"requester": {Visibility: core.Own, Tools: core.ToolNames},
		"org_admin": {Visibility: core.Tenant, Tools: core.ToolNames},
	}}
	read := func(p core.Principal, fn func(core.Adapter, core.Context) error) error {
		return adapter.WithRequest(ctx, p, func(a core.Adapter) error {
			m, err := a.Membership(ctx, p)
			if err != nil {
				return err
			}
			v, ok := core.Authorize(policy, m, "get_ticket")
			if !ok {
				return errors.New("membership denied")
			}
			if err := a.SetVisibility(ctx, v); err != nil {
				return err
			}
			return fn(a, core.Context{Principal: p, Visibility: v})
		})
	}
	t.Run("own ticket and public fields", func(t *testing.T) {
		err := read(alice, func(a core.Adapter, c core.Context) error {
			row, err := a.Get(ctx, c, ids.own)
			if err != nil {
				return err
			}
			got, err := core.ProjectTicket(c, row, ids.own)
			if err != nil {
				return err
			}
			if got.ID != ids.own || got.Description == "" {
				t.Fatalf("own ticket: %+v", got)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("own search excludes peer and foreign tenant", func(t *testing.T) {
		err := read(alice, func(a core.Adapter, c core.Context) error {
			rows, err := a.Search(ctx, c, "import")
			if err != nil {
				return err
			}
			got, err := core.ProjectSearch(c, rows)
			if err != nil {
				return err
			}
			if len(got) != 1 || !reflect.DeepEqual([]string{got[0].ID}, []string{ids.own}) {
				t.Fatalf("search: %+v", got)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct{ label, id string }{{"same tenant peer hidden", ids.peer}, {"foreign tenant hidden", ids.foreign}, {"missing parent hidden", "MISSING"}} {
		t.Run(tc.label, func(t *testing.T) {
			err := read(alice, func(a core.Adapter, c core.Context) error {
				row, err := a.Get(ctx, c, tc.id)
				if err != nil {
					return err
				}
				_, err = core.ProjectTicket(c, row, tc.id)
				if !errors.Is(err, core.ErrNotFound) {
					t.Fatalf("lookup error = %v", err)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("public replies only", func(t *testing.T) {
		err := read(alice, func(a core.Adapter, c core.Context) error {
			row, err := a.Replies(ctx, c, ids.own)
			if err != nil {
				return err
			}
			got, err := core.ProjectReplies(c, row, ids.own)
			if err != nil {
				return err
			}
			if len(got) != 1 || got[0].ID != ids.reply {
				t.Fatalf("replies: %+v", got)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("tenant admin sees peer but not foreign", func(t *testing.T) {
		err := read(admin, func(a core.Adapter, c core.Context) error {
			row, err := a.Get(ctx, c, ids.peer)
			if err != nil {
				return err
			}
			if _, err = core.ProjectTicket(c, row, ids.peer); err != nil {
				return err
			}
			row, err = a.Get(ctx, c, ids.foreign)
			if err != nil {
				return err
			}
			if _, err = core.ProjectTicket(c, row, ids.foreign); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("foreign result = %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("permission narrowing and unknown role deny", func(t *testing.T) {
		m := &core.Membership{Role: "org_admin", Ceiling: core.Own}
		if v, ok := core.Authorize(policy, m, "get_ticket"); !ok || v != core.Own {
			t.Fatal("ceiling not applied")
		}
		if _, ok := core.Authorize(policy, &core.Membership{Role: "unknown", Ceiling: core.Tenant}, "get_ticket"); ok {
			t.Fatal("unknown role allowed")
		}
		policy.Roles["requester"] = core.Role{Visibility: core.Own, Tools: []string{"search_tickets"}}
		if _, ok := core.Authorize(policy, &core.Membership{Role: "requester", Ceiling: core.Own}, "get_ticket"); ok {
			t.Fatal("removed tool allowed")
		}
	})
	t.Run("mixed tenant result fails closed", func(t *testing.T) {
		c := core.Context{Principal: alice, Visibility: core.Own}
		rows := []core.Row[core.Summary]{{Tenant: "acme", Requester: "alice", TicketID: ids.own, Data: core.Summary{ID: ids.own}}, {Tenant: "beta", Requester: "bea", TicketID: ids.foreign, Data: core.Summary{ID: ids.foreign}}}
		if _, err := core.ProjectSearch(c, rows); !errors.Is(err, core.ErrInvalidResult) {
			t.Fatalf("mixed tenant accepted: %v", err)
		}
	})
	t.Run("malformed and private result fails closed", func(t *testing.T) {
		c := core.Context{Principal: alice, Visibility: core.Own}
		row := &core.Row[[]core.PublicReply]{Tenant: "acme", Requester: "alice", TicketID: ids.own, Data: []core.PublicReply{{ID: "private", CreatedAt: "2026-01-01T00:00:00Z", Body: "PRIVATE_MARKER", Public: false}}}
		if _, err := core.ProjectReplies(c, row, ids.own); !errors.Is(err, core.ErrInvalidResult) {
			t.Fatalf("private reply accepted: %v", err)
		}
	})
}

func TestBridgeAdapterConformance(t *testing.T) {
	fixture := fixturebridge.Handler("service-secret")
	var revoked atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() && r.URL.Path == "/v1/membership" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("null"))
			return
		}
		fixture.ServeHTTP(w, r)
	}))
	defer server.Close()
	cert, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "bridge-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TENINT_CA_FILE", ca)
	a, err := bridge.New(config.Adapter{Type: "bridge", BaseURL: server.URL}, "service-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	runAdapterConformance(t, a, conformanceIDs{"fixture", "AC-1", "AC-2", "BE-1", "AR-1"})
	t.Run("membership revocation and recovery", func(t *testing.T) {
		alice := core.Principal{Issuer: "fixture", Subject: "alice", Tenant: "acme"}
		revoked.Store(true)
		m, err := a.Membership(context.Background(), alice)
		if err != nil || m != nil {
			t.Fatalf("revoked membership: %+v %v", m, err)
		}
		revoked.Store(false)
		m, err = a.Membership(context.Background(), alice)
		if err != nil || m == nil || m.Role != "requester" {
			t.Fatalf("restored membership: %+v %v", m, err)
		}
	})
}
