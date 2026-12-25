package fixturebridge

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScopeBeforeSearchLimit(t *testing.T) {
	server := httptest.NewServer(Handler("test-secret"))
	defer server.Close()
	post := func(path string, body any) string {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", server.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer test-secret")
		req.Header.Set("Content-Type", "application/json")
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("status %d", res.StatusCode)
		}
		var buf bytes.Buffer
		buf.ReadFrom(res.Body)
		return buf.String()
	}
	alice := map[string]any{"issuer": "fixture", "subject": "alice", "tenant": "acme", "visibility": "own"}
	admin := map[string]any{"issuer": "fixture", "subject": "admin", "tenant": "acme", "visibility": "tenant"}
	own := post("/v1/search", map[string]any{"context": alice, "query": "CSV import failed"})
	if !strings.Contains(own, "AC-1") || strings.Contains(own, "AC-2") || strings.Contains(own, "BE-1") {
		t.Fatal(own)
	}
	tenant := post("/v1/search", map[string]any{"context": admin, "query": "CSV import failed"})
	if !strings.Contains(tenant, "AC-1") || !strings.Contains(tenant, "AC-2") || strings.Contains(tenant, "BE-1") {
		t.Fatal(tenant)
	}
	hidden := post("/v1/get", map[string]any{"context": alice, "id": "BE-1"})
	if strings.TrimSpace(hidden) != "null" {
		t.Fatal(hidden)
	}
	ownTicket := post("/v1/get", map[string]any{"context": alice, "id": "AC-1"})
	if strings.Contains(ownTicket, "ACME_INTERNAL_NOTE") {
		t.Fatal(ownTicket)
	}
}
