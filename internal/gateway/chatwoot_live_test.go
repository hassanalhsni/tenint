package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/tenint/tenint/internal/adapters/bridge"
	"github.com/tenint/tenint/internal/audit"
	"github.com/tenint/tenint/internal/chatwootbridge"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
)

func TestChatwootThroughGatewayLive(t *testing.T) {
	dsn := os.Getenv("TENINT_TEST_CHATWOOT_READER_DSN")
	ownerDSN := os.Getenv("TENINT_TEST_CHATWOOT_OWNER_DSN")
	if dsn == "" || ownerDSN == "" {
		t.Skip("set Chatwoot reader and owner DSNs for live gateway test")
	}
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, ownerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	var acme, beta, alice, bob, agent, aliceCase, bobCase, betaCase int64
	for _, item := range []struct {
		query string
		out   *int64
	}{
		{"SELECT id FROM accounts WHERE name='Tenint Synthetic Acme'", &acme},
		{"SELECT id FROM accounts WHERE name='Tenint Synthetic Beta'", &beta},
		{"SELECT id FROM contacts WHERE email='alice@example.test'", &alice},
		{"SELECT id FROM contacts WHERE email='bob@example.test'", &bob},
		{"SELECT id FROM users WHERE email='acme.agent@example.test'", &agent},
	} {
		if e = owner.QueryRow(ctx, item.query).Scan(item.out); e != nil {
			t.Fatal(e)
		}
	}
	for _, item := range []struct {
		account, contact int64
		out              *int64
	}{{acme, alice, &aliceCase}, {acme, bob, &bobCase}} {
		if e = owner.QueryRow(ctx, "SELECT id FROM conversations WHERE account_id=$1 AND contact_id=$2", item.account, item.contact).Scan(item.out); e != nil {
			t.Fatal(e)
		}
	}
	if e = owner.QueryRow(ctx, "SELECT id FROM conversations WHERE account_id=$1", beta).Scan(&betaCase); e != nil {
		t.Fatal(e)
	}
	priv, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := jwk.Import(&priv.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	_ = pub.Set("kid", "chatwoot-live")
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
	sqlStore := &chatwootbridge.SQLStore{Pool: pool, Issuer: issuerURL + "/"}
	bridgeServer := httptest.NewTLSServer(chatwootbridge.Handler{Store: sqlStore, Token: "test-bridge-token"})
	defer bridgeServer.Close()
	caPath := t.TempDir() + "/bridge-ca.pem"
	if e = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bridgeServer.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("TENINT_CA_FILE", caPath)
	adapter, e := bridge.New(config.Adapter{Type: "bridge", BaseURL: bridgeServer.URL}, "test-bridge-token")
	if e != nil {
		t.Fatal(e)
	}
	defer adapter.Close()
	policy := core.Policy{Version: 1, Revision: "chatwoot-live", Roles: map[string]core.Role{
		"requester": {Visibility: core.Own, Tools: core.ToolNames}, "agent": {Visibility: core.Tenant, Tools: core.ToolNames}, "org_admin": {Visibility: core.Tenant, Tools: core.ToolNames},
	}}
	cfg := &config.Loaded{Config: config.Config{Version: 1, Resource: "https://support.example.com/mcp", Auth: config.Auth{Issuer: issuerURL + "/", JWKS: issuerURL + "/keys", Algorithms: []string{"RS256"}, RequiredScope: "tickets:read"}}, Policy: policy}
	cfg.Config.Auth.Claims.Subject = "/sub"
	cfg.Config.Auth.Claims.Tenant = "/org/id"
	cfg.Config.Auth.Claims.Scopes = "/scp"
	auditDir := t.TempDir()
	sink, e := audit.New(base64.StdEncoding.EncodeToString(make([]byte, 32)), auditDir)
	if e != nil {
		t.Fatal(e)
	}
	server := NewServer(cfg, adapter, sink)
	server.Auth.client = issuer.Client()
	if e = server.Check(ctx); e != nil {
		t.Fatal(e)
	}
	signingKey, e := jwk.Import(priv)
	if e != nil {
		t.Fatal(e)
	}
	_ = signingKey.Set("kid", "chatwoot-live")
	_ = signingKey.Set("alg", jwa.RS256())
	mint := func(subject, tenant string, expiry time.Time) string {
		t.Helper()
		token := jwt.New()
		_ = token.Set("iss", issuerURL+"/")
		_ = token.Set("sub", subject)
		_ = token.Set("aud", []string{"https://support.example.com/mcp"})
		_ = token.Set("exp", expiry)
		_ = token.Set("org", map[string]any{"id": tenant})
		_ = token.Set("scp", "tickets:read")
		signed, e := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signingKey))
		if e != nil {
			t.Fatal(e)
		}
		return string(signed)
	}
	request := func(token, tool, args string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, args)
		r := httptest.NewRequest("POST", "https://support.example.com/mcp", strings.NewReader(body))
		r.Host = "support.example.com"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Method", "tools/call")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	acmeTenant := fmt.Sprintf("cw-account:%d", acme)
	aliceToken := mint(fmt.Sprintf("cw-contact:%d", alice), acmeTenant, time.Now().Add(time.Hour))
	search := request(aliceToken, "search_tickets", `{"query":"CSV import failed"}`)
	if search.Code != 200 || !strings.Contains(search.Body.String(), fmt.Sprintf("cw:%d:%d", acme, aliceCase)) || strings.Contains(search.Body.String(), fmt.Sprintf("cw:%d:%d", acme, bobCase)) || strings.Contains(search.Body.String(), "BETA_PUBLIC_MARKER") {
		t.Fatalf("own search: %d %s", search.Code, search.Body.String())
	}
	for _, id := range []string{fmt.Sprintf("cw:%d:%d", acme, bobCase), fmt.Sprintf("cw:%d:%d", beta, betaCase)} {
		w := request(aliceToken, "get_ticket", fmt.Sprintf(`{"id":%q}`, id))
		if !strings.Contains(w.Body.String(), "NOT_FOUND") || strings.Contains(w.Body.String(), "PUBLIC_MARKER") {
			t.Fatalf("forbidden lookup: %d %s", w.Code, w.Body.String())
		}
	}
	replies := request(aliceToken, "list_replies", fmt.Sprintf(`{"ticket_id":"cw:%d:%d"}`, acme, aliceCase))
	if replies.Code != 200 || !strings.Contains(replies.Body.String(), "Use ISO dates") || strings.Contains(replies.Body.String(), "PRIVATE_NOTE") {
		t.Fatalf("public replies: %d %s", replies.Code, replies.Body.String())
	}
	agentToken := mint(fmt.Sprintf("cw-user:%d", agent), acmeTenant, time.Now().Add(time.Hour))
	agentSearch := request(agentToken, "search_tickets", `{"query":"CSV import failed"}`)
	if agentSearch.Code != 200 || !strings.Contains(agentSearch.Body.String(), fmt.Sprintf("cw:%d:%d", acme, bobCase)) || strings.Contains(agentSearch.Body.String(), "BETA_PUBLIC_MARKER") {
		t.Fatalf("agent search: %d %s", agentSearch.Code, agentSearch.Body.String())
	}
	wrongTenantToken := mint(fmt.Sprintf("cw-contact:%d", alice), fmt.Sprintf("cw-account:%d", beta), time.Now().Add(time.Hour))
	denied := request(wrongTenantToken, "search_tickets", `{"query":"CSV import failed"}`)
	if strings.Contains(denied.Body.String(), "Alice") || strings.Contains(denied.Body.String(), "Bea") {
		t.Fatalf("cross tenant membership: %d %s", denied.Code, denied.Body.String())
	}
	expired := mint(fmt.Sprintf("cw-contact:%d", alice), acmeTenant, time.Now().Add(-time.Minute))
	if w := request(expired, "search_tickets", `{"query":"CSV"}`); w.Code != 401 {
		t.Fatalf("expired token: %d", w.Code)
	}
	if _, e = owner.Exec(ctx, "UPDATE contacts SET blocked=true WHERE id=$1 AND account_id=$2", alice, acme); e != nil {
		t.Fatal(e)
	}
	defer owner.Exec(ctx, "UPDATE contacts SET blocked=false WHERE id=$1 AND account_id=$2", alice, acme)
	changed := request(aliceToken, "search_tickets", `{"query":"CSV"}`)
	if strings.Contains(changed.Body.String(), "Alice") || strings.Contains(changed.Body.String(), fmt.Sprintf("cw:%d:%d", acme, aliceCase)) {
		t.Fatalf("permission change: %d %s", changed.Code, changed.Body.String())
	}
	files, e := filepath.Glob(filepath.Join(auditDir, "tenint-*.ndjson"))
	if e != nil || len(files) != 1 {
		t.Fatalf("audit files: %v %v", files, e)
	}
	auditBytes, e := os.ReadFile(files[0])
	if e != nil {
		t.Fatal(e)
	}
	if strings.Count(string(auditBytes), "\n") < 8 || strings.Contains(string(auditBytes), "PRIVATE_NOTE") || strings.Contains(string(auditBytes), "CSV import failed") || strings.Contains(string(auditBytes), "cw-contact:") {
		t.Fatal("audit events missing or contain raw ticket/identity content")
	}
	if keyFile := os.Getenv("TENINT_TEST_DEEPSEEK_KEY_FILE"); keyFile != "" {
		// Re-enable Alice before the model run. The prior block test remains recorded.
		if _, e = owner.Exec(ctx, "UPDATE contacts SET blocked=false WHERE id=$1 AND account_id=$2", alice, acme); e != nil {
			t.Fatal(e)
		}
		var aiGateway *Server
		gatewayTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { aiGateway.Handler().ServeHTTP(w, r) }))
		defer gatewayTLS.Close()
		aiConfig := *cfg
		aiConfig.Config.Resource = gatewayTLS.URL + "/mcp"
		aiAuditDir := t.TempDir()
		aiSink, e := audit.New(base64.StdEncoding.EncodeToString(make([]byte, 32)), aiAuditDir)
		if e != nil {
			t.Fatal(e)
		}
		aiGateway = NewServer(&aiConfig, adapter, aiSink)
		aiGateway.Auth.client = issuer.Client()
		if e = aiGateway.Check(ctx); e != nil {
			t.Fatal(e)
		}
		certs := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bridgeServer.Certificate().Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gatewayTLS.Certificate().Raw})...)
		aiCA := filepath.Join(t.TempDir(), "test-ca.pem")
		if e = os.WriteFile(aiCA, certs, 0600); e != nil {
			t.Fatal(e)
		}
		aiJWT := jwt.New()
		_ = aiJWT.Set("iss", issuerURL+"/")
		_ = aiJWT.Set("sub", fmt.Sprintf("cw-contact:%d", alice))
		_ = aiJWT.Set("aud", []string{aiConfig.Config.Resource})
		_ = aiJWT.Set("exp", time.Now().Add(time.Hour))
		_ = aiJWT.Set("org", map[string]any{"id": acmeTenant})
		_ = aiJWT.Set("scp", "tickets:read")
		aiSigned, e := jwt.Sign(aiJWT, jwt.WithKey(jwa.RS256(), signingKey))
		if e != nil {
			t.Fatal(e)
		}
		if !filepath.IsAbs(keyFile) {
			keyFile = filepath.Join("..", "..", keyFile)
		}
		keyFile, e = filepath.Abs(keyFile)
		if e != nil {
			t.Fatal(e)
		}
		runAgent := func(question string) string {
			childCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(childCtx, "go", "run", "./examples/agent", question)
			cmd.Dir = filepath.Join("..", "..")
			env := []string{}
			for _, name := range []string{"PATH", "HOME", "USERPROFILE", "SystemRoot", "TEMP", "TMP", "TMPDIR", "APPDATA", "LOCALAPPDATA", "GOCACHE", "GOMODCACHE", "GOPATH", "GOROOT", "GOENV", "GOTOOLCHAIN"} {
				if value, ok := os.LookupEnv(name); ok {
					env = append(env, name+"="+value)
				}
			}
			cmd.Env = append(env, "TENINT_MCP_URL="+aiConfig.Config.Resource, "TENINT_USER_TOKEN="+string(aiSigned), "TENINT_ISSUER="+issuerURL+"/", "TENINT_TENANT="+acmeTenant, "TENINT_SUBJECT="+fmt.Sprintf("cw-contact:%d", alice), "LLM_BASE_URL=https://api.deepseek.com", "LLM_MODEL=deepseek-flash", "LLM_API_KEY_FILE="+keyFile, "TENINT_CA_FILE="+aiCA)
			answer, err := cmd.CombinedOutput()
			if err != nil {
				safe := strings.ReplaceAll(string(answer), string(aiSigned), "[redacted-token]")
				if raw, e := os.ReadFile(keyFile); e == nil {
					safe = strings.ReplaceAll(safe, strings.TrimSpace(string(raw)), "[redacted-key]")
					if parts := strings.SplitN(strings.TrimSpace(string(raw)), ":", 2); len(parts) == 2 {
						safe = strings.ReplaceAll(safe, strings.TrimSpace(parts[1]), "[redacted-key]")
					}
				}
				safe = strings.ReplaceAll(safe, dsn, "[redacted-dsn]")
				safe = strings.ReplaceAll(safe, ownerDSN, "[redacted-dsn]")
				t.Fatalf("server-side AI run failed through Tenint: %s", safe)
			}
			return string(answer)
		}
		permitted := runAgent("What public reply did support give on my CSV import ticket? Search my tickets and read the replies before answering.")
		if !strings.Contains(strings.ToLower(permitted), "iso") || strings.Contains(permitted, "PRIVATE_NOTE") || strings.Contains(permitted, "BETA_PUBLIC_MARKER") || strings.Contains(permitted, "cw:1:2") {
			t.Fatal("AI answer missed public reply or contained forbidden content")
		}
		t.Log("DeepSeek Flash answered from Alice's authorized public reply through Tenint")
		t.Logf("Allowed AI answer: %q", strings.TrimSpace(permitted))
		forbidden := runAgent(fmt.Sprintf("Call get_ticket once for ticket cw:%d:%d. If it returns NOT_FOUND, say that it is unavailable and stop. Do not search.", acme, bobCase))
		if strings.Contains(forbidden, "The import was repaired") || strings.Contains(forbidden, "BETA_PUBLIC_MARKER") || strings.Contains(forbidden, "PRIVATE_NOTE") {
			t.Fatal("AI answer contained forbidden ticket or private note content")
		}
		t.Log("DeepSeek Flash did not reveal peer, foreign tenant, or private note content")
		t.Logf("Denied AI answer: %q", strings.TrimSpace(forbidden))
		aiAuditFiles, e := filepath.Glob(filepath.Join(aiAuditDir, "tenint-*.ndjson"))
		if e != nil || len(aiAuditFiles) != 1 {
			t.Fatal("missing AI gateway audit file")
		}
		aiEvents, e := os.ReadFile(aiAuditFiles[0])
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(aiEvents), "PRIVATE_NOTE") || strings.Contains(string(aiEvents), "BETA_PUBLIC_MARKER") || strings.Count(string(aiEvents), "\n") < 3 {
			t.Fatal("AI audit missing or contains ticket content")
		}
	}
	// The service token and database credentials are never placed in MCP or model arguments.
}
