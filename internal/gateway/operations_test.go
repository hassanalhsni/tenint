package gateway

import (
	"context"
	crand "crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/tenint/tenint/internal/audit"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
)

type operationsAdapter struct{ unavailable atomic.Bool }

func (a *operationsAdapter) Check(context.Context) error {
	if a.unavailable.Load() {
		return errors.New("synthetic dependency down")
	}
	return nil
}
func (a *operationsAdapter) WithRequest(_ context.Context, _ core.Principal, fn func(core.Adapter) error) error {
	if a.unavailable.Load() {
		return errors.New("synthetic dependency down")
	}
	return fn(a)
}
func (*operationsAdapter) SetVisibility(context.Context, core.Visibility) error { return nil }
func (*operationsAdapter) Membership(_ context.Context, p core.Principal) (*core.Membership, error) {
	if p.Tenant != "acme" || (p.Subject != "alice" && p.Subject != "bob") {
		return nil, nil
	}
	return &core.Membership{Role: "requester", Ceiling: core.Own}, nil
}
func (*operationsAdapter) Search(_ context.Context, c core.Context, _ string) ([]core.Row[core.Summary], error) {
	id := "A-1"
	if c.Subject == "bob" {
		id = "A-2"
	}
	return []core.Row[core.Summary]{{Tenant: "acme", Requester: c.Subject, TicketID: id, Data: core.Summary{ID: id, Subject: "Synthetic import", Status: "open"}}}, nil
}
func (*operationsAdapter) Get(_ context.Context, c core.Context, id string) (*core.Row[core.Ticket], error) {
	own := "A-1"
	if c.Subject == "bob" {
		own = "A-2"
	}
	if id != own {
		return nil, nil
	}
	return &core.Row[core.Ticket]{Tenant: "acme", Requester: c.Subject, TicketID: id, Data: core.Ticket{Summary: core.Summary{ID: id, Subject: "Synthetic import", Status: "open"}, Description: "Public cause"}}, nil
}
func (*operationsAdapter) Replies(context.Context, core.Context, string) (*core.Row[[]core.PublicReply], error) {
	return nil, nil
}
func (*operationsAdapter) Close() error { return nil }

type operationsRig struct {
	server    *Server
	adapter   *operationsAdapter
	issuer    *httptest.Server
	issuerURL string
	private   *rsa.PrivateKey
	signing   jwk.Key
	jwks      jwk.Set
	mu        sync.Mutex
}

func newOperationsRig(t *testing.T) *operationsRig {
	t.Helper()
	priv, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Import(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub.Set("kid", "first")
	_ = pub.Set("alg", jwa.RS256())
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	r := &operationsRig{private: priv, jwks: set}
	r.issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(req.URL.Path, "openid-configuration") {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": r.issuerURL + "/", "jwks_uri": r.issuerURL + "/keys"})
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		_ = json.NewEncoder(w).Encode(r.jwks)
	}))
	t.Cleanup(r.issuer.Close)
	r.issuerURL = r.issuer.URL
	auth := config.Auth{Issuer: r.issuerURL + "/", JWKS: r.issuerURL + "/keys", Algorithms: []string{"RS256"}, RequiredScope: "tickets:read"}
	auth.Claims.Subject = "/sub"
	auth.Claims.Tenant = "/org/id"
	auth.Claims.Scopes = "/scp"
	cfg := &config.Loaded{Config: config.Config{Version: 1, Resource: "https://support.example.com/mcp", Auth: auth}, Policy: core.Policy{Version: 1, Revision: "operations-1", Roles: map[string]core.Role{"requester": {Visibility: core.Own, Tools: core.ToolNames}}}}
	sink, err := audit.New(base64.StdEncoding.EncodeToString(make([]byte, 32)), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r.adapter = &operationsAdapter{}
	r.server = NewServer(cfg, r.adapter, sink)
	r.server.Auth.client = r.issuer.Client()
	if err := r.server.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *operationsRig) token(t *testing.T, priv *rsa.PrivateKey, kid, subject, tenant string) string {
	t.Helper()
	key, err := jwk.Import(priv)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set("kid", kid)
	_ = key.Set("alg", jwa.RS256())
	tok := jwt.New()
	_ = tok.Set("iss", r.issuerURL+"/")
	_ = tok.Set("sub", subject)
	_ = tok.Set("aud", []string{"https://support.example.com/mcp"})
	_ = tok.Set("exp", time.Now().Add(time.Hour))
	_ = tok.Set("org", map[string]any{"id": tenant})
	_ = tok.Set("scp", "tickets:read")
	_ = tok.Set("role", "org_admin")
	b, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func operationsRequest(server *Server, token, method, tool, args string) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"%s","params":{"name":"%s","arguments":%s}}`, method, tool, args)
	if method == "tools/list" {
		body = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	}
	req := httptest.NewRequest("POST", "https://support.example.com/mcp", strings.NewReader(body))
	req.Host = "support.example.com"
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Method", method)
	req.Header.Set("X-Tenant", "beta")
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	return w
}

func TestForgedClaimsConcurrentSessionsAndRecovery(t *testing.T) {
	r := newOperationsRig(t)
	alice := r.token(t, r.private, "first", "alice", "acme")
	bob := r.token(t, r.private, "first", "bob", "acme")
	wrongTenant := r.token(t, r.private, "first", "alice", "beta")
	if w := operationsRequest(r.server, wrongTenant, "tools/call", "get_ticket", `{"id":"A-1"}`); w.Code != 403 {
		t.Fatalf("forged tenant status %d", w.Code)
	}
	if w := operationsRequest(r.server, alice, "tools/call", "get_ticket", `{"id":"A-2"}`); w.Code != 200 || !strings.Contains(w.Body.String(), "NOT_FOUND") || strings.Contains(w.Body.String(), "Public cause") {
		t.Fatalf("JWT role or tenant header escalated access: %d", w.Code)
	}
	var group sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 20; i++ {
		for _, tc := range []struct{ token, id, other string }{{alice, "A-1", "A-2"}, {bob, "A-2", "A-1"}} {
			group.Add(1)
			go func(token, id, other string) {
				defer group.Done()
				w := operationsRequest(r.server, token, "tools/call", "get_ticket", fmt.Sprintf(`{"id":%q}`, id))
				if w.Code != 200 || !strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), other) {
					errs <- fmt.Errorf("cross-session result for %s: status %d", id, w.Code)
				}
			}(tc.token, tc.id, tc.other)
		}
	}
	group.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	r.server.Config.Policy.Roles["requester"] = core.Role{Visibility: core.Own, Tools: []string{"search_tickets"}}
	listed := operationsRequest(r.server, alice, "tools/list", "", `{}`)
	if listed.Code != 200 || strings.Contains(listed.Body.String(), "get_ticket") || !strings.Contains(listed.Body.String(), "search_tickets") {
		t.Fatalf("discovery did not narrow with policy: %d", listed.Code)
	}
	if w := operationsRequest(r.server, alice, "tools/call", "get_ticket", `{"id":"A-1"}`); strings.Contains(w.Body.String(), "Public cause") {
		t.Fatal("removed tool still executed")
	}
	r.server.Config.Policy.Roles["requester"] = core.Role{Visibility: core.Own, Tools: core.ToolNames}
	r.adapter.unavailable.Store(true)
	if err := r.server.Check(context.Background()); err == nil {
		t.Fatal("dependency loss not detected")
	}
	ready := httptest.NewRecorder()
	r.server.Handler().ServeHTTP(ready, httptest.NewRequest("GET", "https://support.example.com/readyz", nil))
	if ready.Code != 503 {
		t.Fatalf("ready on dependency loss: %d", ready.Code)
	}
	if w := operationsRequest(r.server, alice, "tools/call", "get_ticket", `{"id":"A-1"}`); w.Code != 503 || strings.Contains(w.Body.String(), "Public cause") {
		t.Fatalf("data released during dependency loss: %d", w.Code)
	}
	r.adapter.unavailable.Store(false)
	if err := r.server.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	ready = httptest.NewRecorder()
	r.server.Handler().ServeHTTP(ready, httptest.NewRequest("GET", "https://support.example.com/readyz", nil))
	if ready.Code != 200 {
		t.Fatalf("not ready after recovery: %d", ready.Code)
	}
	if w := operationsRequest(r.server, alice, "tools/call", "get_ticket", `{"id":"A-1"}`); w.Code != 200 || !strings.Contains(w.Body.String(), "Public cause") {
		t.Fatalf("failed after recovery: %d", w.Code)
	}
}

func TestJWKSKeyRotationAndUnknownKeyRateLimit(t *testing.T) {
	r := newOperationsRig(t)
	first := r.token(t, r.private, "first", "alice", "acme")
	if _, reason := r.server.Auth.Verify(context.Background(), "Bearer "+first); reason != "" {
		t.Fatal(reason)
	}
	secondKey, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Import(&secondKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub.Set("kid", "second")
	_ = pub.Set("alg", jwa.RS256())
	newSet := jwk.NewSet()
	_ = newSet.AddKey(pub)
	r.mu.Lock()
	r.jwks = newSet
	r.mu.Unlock()
	second := r.token(t, secondKey, "second", "alice", "acme")
	if _, reason := r.server.Auth.Verify(context.Background(), "Bearer "+second); reason != "INVALID_TOKEN" {
		t.Fatalf("unknown key bypassed refresh limit: %s", reason)
	}
	r.server.Auth.mu.Lock()
	r.server.Auth.refreshed = time.Now().Add(-31 * time.Second)
	r.server.Auth.mu.Unlock()
	if _, reason := r.server.Auth.Verify(context.Background(), "Bearer "+second); reason != "" {
		t.Fatalf("new key denied after refresh: %s", reason)
	}
	if _, reason := r.server.Auth.Verify(context.Background(), "Bearer "+first); reason != "INVALID_TOKEN" {
		t.Fatalf("retired key accepted: %s", reason)
	}
}
