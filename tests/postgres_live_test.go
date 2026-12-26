package tests

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/tenint/tenint/internal/adapters/postgres"
	"github.com/tenint/tenint/internal/core"
)

// Run only against a disposable, empty database supplied by the test harness.
func TestPostgresRLSLive(t *testing.T) {
	ownerDSN := os.Getenv("TENINT_TEST_POSTGRES_OWNER_DSN")
	if ownerDSN == "" {
		t.Skip("set TENINT_TEST_POSTGRES_OWNER_DSN for live PostgreSQL RLS test")
	}
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, ownerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	migration, e := os.ReadFile(filepath.Join("..", "packages", "adapters", "postgres", "migrations", "001_init.sql"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = owner.Exec(ctx, string(migration)); e != nil {
		t.Fatal(e)
	}
	role := fmt.Sprintf("tenint_live_reader_%d", time.Now().UnixNano())
	_, e = owner.Exec(ctx, `INSERT INTO memberships(issuer,subject,tenant,role,ceiling) VALUES
    ('https://test-issuer/','alice','acme','requester','own'),
    ('https://test-issuer/','bob','acme','requester','own'),
    ('https://test-issuer/','admin','acme','org_admin','tenant'),
    ('https://test-issuer/','bea','beta','requester','own');
  INSERT INTO tickets(tenant,id,requester,subject,status,description,created_at) VALUES
    ('acme','A-1','alice','Import failed','open','Alice public',now()),
    ('acme','A-2','bob','Import failed','open','Bob public',now()),
    ('beta','B-1','bea','Import failed','open','Beta public',now());
  INSERT INTO replies(tenant,ticket_id,id,public,body,created_at) VALUES
    ('acme','A-1','R-1',true,'Visible public reply',now()),
    ('acme','A-1','R-2',false,'PRIVATE_NOTE_MARKER',now());
	`)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = owner.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'test_reader_only'", role)); e != nil {
		t.Fatal(e)
	}
	if _, e = owner.Exec(ctx, fmt.Sprintf("GRANT USAGE ON SCHEMA public TO %s; GRANT SELECT ON memberships,tickets,replies,tenint_migrations TO %s", role, role)); e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(ownerDSN)
	if e != nil {
		t.Fatal(e)
	}
	u.User = url.UserPassword(role, "test_reader_only")
	reader, e := postgres.New(ctx, u.String())
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	if e = reader.Check(ctx); e != nil {
		t.Fatalf("readiness/RLS check: %v", e)
	}
	runAdapterConformance(t, reader, conformanceIDs{"https://test-issuer/", "A-1", "A-2", "B-1", "R-1"})
	alice := core.Principal{Issuer: "https://test-issuer/", Subject: "alice", Tenant: "acme"}
	e = reader.WithRequest(ctx, alice, func(a core.Adapter) error {
		m, e := a.Membership(ctx, alice)
		if e != nil || m == nil || m.Role != "requester" {
			t.Fatalf("membership: %+v %v", m, e)
		}
		if e = a.SetVisibility(ctx, core.Own); e != nil {
			return e
		}
		rows, e := a.Search(ctx, core.Context{Principal: alice, Visibility: core.Own}, "Import")
		if e != nil || len(rows) != 1 || rows[0].TicketID != "A-1" {
			t.Fatalf("own search: %+v %v", rows, e)
		}
		bob, e := a.Get(ctx, core.Context{Principal: alice, Visibility: core.Own}, "A-2")
		if e != nil || bob != nil {
			t.Fatalf("peer lookup: %+v %v", bob, e)
		}
		beta, e := a.Get(ctx, core.Context{Principal: alice, Visibility: core.Own}, "B-1")
		if e != nil || beta != nil {
			t.Fatalf("tenant lookup: %+v %v", beta, e)
		}
		replies, e := a.Replies(ctx, core.Context{Principal: alice, Visibility: core.Own}, "A-1")
		if e != nil || replies == nil || len(replies.Data) != 1 || replies.Data[0].Body != "Visible public reply" {
			t.Fatalf("public replies: %+v %v", replies, e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	admin := core.Principal{Issuer: alice.Issuer, Subject: "admin", Tenant: "acme"}
	e = reader.WithRequest(ctx, admin, func(a core.Adapter) error {
		if e := a.SetVisibility(ctx, core.Tenant); e != nil {
			return e
		}
		rows, e := a.Search(ctx, core.Context{Principal: admin, Visibility: core.Tenant}, "Import")
		if e != nil || len(rows) != 2 {
			t.Fatalf("tenant admin search: %+v %v", rows, e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	t.Run("rollback clears request context before pool reuse", func(t *testing.T) {
		rollback := fmt.Errorf("synthetic rollback")
		if got := reader.WithRequest(ctx, admin, func(a core.Adapter) error {
			if err := a.SetVisibility(ctx, core.Tenant); err != nil {
				return err
			}
			return rollback
		}); got != rollback {
			t.Fatalf("rollback result: %v", got)
		}
		if err := reader.WithRequest(ctx, alice, func(a core.Adapter) error {
			if err := a.SetVisibility(ctx, core.Own); err != nil {
				return err
			}
			rows, err := a.Search(ctx, core.Context{Principal: alice, Visibility: core.Own}, "Import")
			if err != nil {
				return err
			}
			if len(rows) != 1 || rows[0].TicketID != "A-1" {
				t.Fatalf("pooled transaction leaked prior visibility: %+v", rows)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	if _, e = owner.Exec(ctx, `UPDATE memberships SET active=false WHERE issuer='https://test-issuer/' AND subject='alice' AND tenant='acme'`); e != nil {
		t.Fatal(e)
	}
	e = reader.WithRequest(ctx, alice, func(a core.Adapter) error {
		m, e := a.Membership(ctx, alice)
		if e != nil || m != nil {
			t.Fatalf("revoked membership: %+v %v", m, e)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
