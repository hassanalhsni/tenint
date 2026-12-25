package tests

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tenint/tenint/internal/adapters/bridge"
	"github.com/tenint/tenint/internal/chatwootbridge"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
)

// This test requires a running, seeded Chatwoot database. It exercises the same
// SQLStore used by the HTTPS bridge, not a fixture implementation.
func TestChatwootSeededAccessLive(t *testing.T) {
	dsn := os.Getenv("TENINT_TEST_CHATWOOT_READER_DSN")
	if dsn == "" {
		t.Skip("set TENINT_TEST_CHATWOOT_READER_DSN for live Chatwoot test")
	}
	ctx := context.Background()
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	s := &chatwootbridge.SQLStore{Pool: pool, Issuer: "https://test-issuer.local/"}
	if e = s.Ready(ctx); e != nil {
		t.Fatal(e)
	}
	httpsServer := httptest.NewTLSServer(chatwootbridge.Handler{Store: s, Token: "test-bridge-service-token"})
	defer httpsServer.Close()
	caPath := t.TempDir() + "/bridge-ca.pem"
	if e = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpsServer.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("TENINT_CA_FILE", caPath)
	adapter, e := bridge.New(config.Adapter{Type: "bridge", BaseURL: httpsServer.URL}, "test-bridge-service-token")
	if e != nil {
		t.Fatal(e)
	}
	defer adapter.Close()
	if e = adapter.Check(ctx); e != nil {
		t.Fatalf("HTTPS bridge health: %v", e)
	}
	var acme, beta, alice, bob, bea, agent int64
	for _, item := range []struct {
		name string
		dest *int64
	}{{"Tenint Synthetic Acme", &acme}, {"Tenint Synthetic Beta", &beta}} {
		if e = pool.QueryRow(ctx, "SELECT id FROM accounts WHERE name=$1", item.name).Scan(item.dest); e != nil {
			t.Fatal(e)
		}
	}
	for _, item := range []struct {
		email string
		dest  *int64
	}{{"alice@example.test", &alice}, {"bob@example.test", &bob}, {"bea@example.test", &bea}} {
		if e = pool.QueryRow(ctx, "SELECT id FROM contacts WHERE email=$1", item.email).Scan(item.dest); e != nil {
			t.Fatal(e)
		}
	}
	if e = pool.QueryRow(ctx, "SELECT id FROM users WHERE email='acme.agent@example.test'").Scan(&agent); e == nil {
		t.Fatal("reader unexpectedly has users table access")
	}
	// The agent ID is fetched through the Chatwoot owner connection only below.
	aliceP := core.Principal{Issuer: s.Issuer, Subject: fmt.Sprintf("cw-contact:%d", alice), Tenant: fmt.Sprintf("cw-account:%d", acme)}
	m, e := s.Membership(ctx, aliceP)
	if e != nil || m == nil || m.Role != "requester" {
		t.Fatalf("Alice membership: %+v %v", m, e)
	}
	aliceC := core.Context{Principal: aliceP, Visibility: core.Own}
	rows, e := s.Search(ctx, aliceC, "CSV import failed")
	if e != nil || len(rows) != 1 || !strings.Contains(rows[0].Data.Subject, "Alice") {
		t.Fatalf("own search: %+v %v", rows, e)
	}
	caseID := rows[0].TicketID
	bridgeRows, e := adapter.Search(ctx, aliceC, "CSV import failed")
	if e != nil || len(bridgeRows) != 1 {
		t.Fatalf("HTTPS search: %+v %v", bridgeRows, e)
	}
	if _, e = core.ProjectSearch(aliceC, bridgeRows); e != nil {
		t.Fatalf("Tenint projection: %v", e)
	}
	ticket, e := s.Get(ctx, aliceC, caseID)
	if e != nil || ticket == nil || ticket.Requester != aliceP.Subject {
		t.Fatalf("own lookup: %+v %v", ticket, e)
	}
	replies, e := s.Replies(ctx, aliceC, caseID)
	if e != nil || replies == nil || len(replies.Data) != 1 || replies.Data[0].Body != "Use ISO dates and retry the import." {
		t.Fatalf("public replies: %+v %v", replies, e)
	}
	for _, r := range replies.Data {
		if strings.Contains(r.Body, "PRIVATE_NOTE") {
			t.Fatal("private note leaked")
		}
	}
	bridgeReplies, e := adapter.Replies(ctx, aliceC, caseID)
	if e != nil || bridgeReplies == nil || len(bridgeReplies.Data) != 1 {
		t.Fatalf("HTTPS replies: %+v %v", bridgeReplies, e)
	}
	var bobConversation, beaConversation int64
	if e = pool.QueryRow(ctx, "SELECT id FROM conversations WHERE account_id=$1 AND contact_id=$2", acme, bob).Scan(&bobConversation); e != nil {
		t.Fatal(e)
	}
	if e = pool.QueryRow(ctx, "SELECT id FROM conversations WHERE account_id=$1 AND contact_id=$2", beta, bea).Scan(&beaConversation); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{fmt.Sprintf("cw:%d:%d", acme, bobConversation), fmt.Sprintf("cw:%d:%d", beta, beaConversation)} {
		v, e := s.Get(ctx, aliceC, id)
		if e != nil || v != nil {
			t.Fatalf("forbidden direct lookup %s: %+v %v", id, v, e)
		}
	}
	wrongTenant := core.Principal{Issuer: s.Issuer, Subject: aliceP.Subject, Tenant: fmt.Sprintf("cw-account:%d", beta)}
	m, e = s.Membership(ctx, wrongTenant)
	if e != nil || m != nil {
		t.Fatalf("cross tenant membership: %+v %v", m, e)
	}
	ownerDSN := os.Getenv("TENINT_TEST_CHATWOOT_OWNER_DSN")
	if ownerDSN == "" {
		return
	}
	owner, e := pgx.Connect(ctx, ownerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	if e = owner.QueryRow(ctx, "SELECT id FROM users WHERE email='acme.agent@example.test'").Scan(&agent); e != nil {
		t.Fatal(e)
	}
	agentP := core.Principal{Issuer: s.Issuer, Subject: fmt.Sprintf("cw-user:%d", agent), Tenant: aliceP.Tenant}
	agentC := core.Context{Principal: agentP, Visibility: core.Tenant}
	rows, e = s.Search(ctx, agentC, "CSV import failed")
	if e != nil || len(rows) != 2 {
		t.Fatalf("agent tenant search: %+v %v", rows, e)
	}
	var inboxID int64
	if e = owner.QueryRow(ctx, "SELECT inbox_id FROM conversations WHERE contact_id=$1 AND account_id=$2", alice, acme).Scan(&inboxID); e != nil {
		t.Fatal(e)
	}
	if _, e = owner.Exec(ctx, "DELETE FROM inbox_members WHERE inbox_id=$1 AND user_id=$2", inboxID, agent); e != nil {
		t.Fatal(e)
	}
	removed := true
	defer func() {
		if removed {
			_, _ = owner.Exec(ctx, "INSERT INTO inbox_members(inbox_id,user_id,created_at,updated_at) VALUES($1,$2,now(),now()) ON CONFLICT DO NOTHING", inboxID, agent)
		}
	}()
	rows, e = s.Search(ctx, agentC, "CSV import failed")
	if e != nil || len(rows) != 0 {
		t.Fatalf("removed inbox membership search: %+v %v", rows, e)
	}
	blockedCase, e := s.Get(ctx, agentC, caseID)
	if e != nil || blockedCase != nil {
		t.Fatalf("removed inbox membership lookup: %+v %v", blockedCase, e)
	}
	if _, e = owner.Exec(ctx, "INSERT INTO inbox_members(inbox_id,user_id,created_at,updated_at) VALUES($1,$2,now(),now()) ON CONFLICT DO NOTHING", inboxID, agent); e != nil {
		t.Fatal(e)
	}
	removed = false
	if _, e = owner.Exec(ctx, "UPDATE contacts SET blocked=true WHERE id=$1 AND account_id=$2", alice, acme); e != nil {
		t.Fatal(e)
	}
	defer owner.Exec(ctx, "UPDATE contacts SET blocked=false WHERE id=$1 AND account_id=$2", alice, acme)
	m, e = s.Membership(ctx, aliceP)
	if e != nil || m != nil {
		t.Fatalf("blocked contact membership: %+v %v", m, e)
	}
	rows, e = s.Search(ctx, aliceC, "CSV import failed")
	if e != nil || len(rows) != 0 {
		t.Fatalf("blocked contact search: %+v %v", rows, e)
	}
}

func TestChatwootBridgeOutageLive(t *testing.T) {
	dsn := os.Getenv("TENINT_TEST_CHATWOOT_READER_DSN")
	if dsn == "" {
		t.Skip("set TENINT_TEST_CHATWOOT_READER_DSN")
	}
	ctx := context.Background()
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	store := &chatwootbridge.SQLStore{Pool: pool, Issuer: "https://test-issuer.local/"}
	if e = store.Ready(ctx); e != nil {
		t.Fatal(e)
	}
	h := chatwootbridge.Handler{Store: store, Token: "test-token"}
	pool.Close()
	for _, item := range []struct{ method, path, body string }{{"GET", "/v1/health", ""}, {"POST", "/v1/membership", `{"issuer":"https://test-issuer.local/","subject":"cw-contact:1","tenant":"cw-account:1"}`}} {
		r := httptest.NewRequest(item.method, item.path, strings.NewReader(item.body))
		r.Header.Set("Authorization", "Bearer test-token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s outage status %d", item.path, w.Code)
		}
	}
}
