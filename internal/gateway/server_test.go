package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/tenint/tenint/internal/audit"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeAdapter struct{ foreign bool }

func (*fakeAdapter) Check(context.Context) error { return nil }
func (a *fakeAdapter) WithRequest(_ context.Context, _ core.Principal, fn func(core.Adapter) error) error {
	return fn(a)
}
func (*fakeAdapter) SetVisibility(context.Context, core.Visibility) error { return nil }
func (*fakeAdapter) Membership(_ context.Context, _ core.Principal) (*core.Membership, error) {
	return &core.Membership{Role: "requester", Ceiling: core.Own}, nil
}
func (a *fakeAdapter) Search(_ context.Context, c core.Context, _ string) ([]core.Row[core.Summary], error) {
	tenant := c.Tenant
	if a.foreign {
		tenant = "beta"
	}
	return []core.Row[core.Summary]{{Tenant: tenant, Requester: c.Subject, TicketID: "AC-1", Data: core.Summary{ID: "AC-1", Subject: "Import", Status: "open"}}}, nil
}
func (*fakeAdapter) Get(context.Context, core.Context, string) (*core.Row[core.Ticket], error) {
	return nil, nil
}
func (*fakeAdapter) Replies(context.Context, core.Context, string) (*core.Row[[]core.PublicReply], error) {
	return nil, nil
}
func (*fakeAdapter) Close() error { return nil }
func TestGatewayAuthAndIsolation(t *testing.T) {
	priv, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := jwk.Import(&priv.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	_ = pub.Set("kid", "test")
	_ = pub.Set("alg", jwa.RS256())
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	var issuerURL string
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "openid-configuration") {
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuerURL + "/", "jwks_uri": issuerURL + "/keys"})
		} else {
			_ = json.NewEncoder(w).Encode(set)
		}
	}))
	defer issuer.Close()
	issuerURL = issuer.URL
	policy := core.Policy{Version: 1, Revision: "test-1", Roles: map[string]core.Role{"requester": {Visibility: core.Own, Tools: core.ToolNames}}}
	cfg := &config.Loaded{Config: config.Config{Version: 1, Resource: "https://support.example.com/mcp", Auth: config.Auth{Issuer: issuerURL + "/", JWKS: issuerURL + "/keys", Algorithms: []string{"RS256"}, RequiredScope: "tickets:read"}}, Policy: policy}
	cfg.Config.Auth.Claims.Subject = "/sub"
	cfg.Config.Auth.Claims.Tenant = "/org/id"
	cfg.Config.Auth.Claims.Scopes = "/scp"
	sink, e := audit.New(base64.StdEncoding.EncodeToString(make([]byte, 32)), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	adapter := &fakeAdapter{}
	server := NewServer(cfg, adapter, sink)
	server.Auth.client = issuer.Client()
	if e = server.Check(context.Background()); e != nil {
		t.Fatal(e)
	}
	token := jwt.New()
	_ = token.Set("iss", issuerURL+"/")
	_ = token.Set("sub", "alice")
	_ = token.Set("aud", []string{"https://support.example.com/mcp"})
	_ = token.Set("exp", time.Now().Add(time.Hour))
	_ = token.Set("org", map[string]any{"id": "acme"})
	_ = token.Set("scp", "tickets:read")
	signingKey, e := jwk.Import(priv)
	if e != nil {
		t.Fatal(e)
	}
	_ = signingKey.Set("kid", "test")
	_ = signingKey.Set("alg", jwa.RS256())
	signed, e := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signingKey))
	if e != nil {
		t.Fatal(e)
	}
	request := func(authHeader string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://support.example.com/mcp", strings.NewReader(body))
		r.Host = "support.example.com"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if strings.Contains(body, `"method":"tools/list"`) {
			r.Header.Set("Mcp-Method", "tools/list")
		} else {
			r.Header.Set("Mcp-Method", "tools/call")
		}
		if authHeader != "" {
			r.Header.Set("Authorization", authHeader)
		}
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_tickets","arguments":{"query":"Import"}}}`
	unauth := request("", call)
	if unauth.Code != 401 {
		t.Fatalf("unauthorized status: %d %s", unauth.Code, unauth.Body.String())
	}
	allowed := request("Bearer "+string(signed), call)
	if allowed.Code != 200 || !strings.Contains(allowed.Body.String(), "AC-1") {
		t.Fatalf("allowed: %d %s", allowed.Code, allowed.Body.String())
	}
	server.Config.Policy.Roles["requester"] = core.Role{Visibility: core.Own, Tools: []string{"search_tickets"}}
	listed := request("Bearer "+string(signed), `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if listed.Code != 200 || !strings.Contains(listed.Body.String(), "search_tickets") || strings.Contains(listed.Body.String(), "get_ticket") || strings.Contains(listed.Body.String(), "list_replies") {
		t.Fatalf("filtered discovery: %d %s", listed.Code, listed.Body.String())
	}
	server.SetReady(false)
	unready := request("Bearer "+string(signed), call)
	if unready.Code != 503 {
		t.Fatalf("unready status: %d", unready.Code)
	}
	server.SetReady(true)
	adapter.foreign = true
	blocked := request("Bearer "+string(signed), call)
	if strings.Contains(blocked.Body.String(), "AC-1") || !strings.Contains(blocked.Body.String(), "INVALID_RESULT") {
		t.Fatalf("foreign response leaked: %d %s", blocked.Code, blocked.Body.String())
	}
	adapter.foreign = false
	sinkPath := filepath.Join(t.TempDir(), "blocked-sink")
	if err := os.WriteFile(sinkPath, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	badSink, err := audit.New(base64.StdEncoding.EncodeToString(make([]byte, 32)), sinkPath)
	if err != nil {
		t.Fatal(err)
	}
	server.Audit = badSink
	sinkFailure := request("Bearer "+string(signed), call)
	if sinkFailure.Code != 503 || strings.Contains(sinkFailure.Body.String(), "AC-1") || server.Ready() {
		t.Fatalf("audit failure released data: %d %s", sinkFailure.Code, sinkFailure.Body.String())
	}
}
