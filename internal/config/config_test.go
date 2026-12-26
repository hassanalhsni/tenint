package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/tenint/tenint/internal/core"
	"testing"
)

func TestDuplicateJSON(t *testing.T) {
	for _, raw := range []string{`{"a":1,"a":2}`, `{"a":{"x":1,"\u0078":2}}`} {
		if CheckJSON([]byte(raw)) == nil {
			t.Fatalf("accepted duplicate: %s", raw)
		}
	}
	if err := CheckJSON([]byte(`{"a":[1,{"b":true}]}`)); err != nil {
		t.Fatal(err)
	}
}
func TestExistingExampleConfigLoads(t *testing.T) {
	t.Setenv("TENINT_DATABASE_URL", "postgresql://example.invalid/tenint")
	t.Setenv("TENINT_AUDIT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	loaded, err := Load(filepath.Join("..", "..", "examples", "config", "tenint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Config.Version != 1 || loaded.Policy.Revision != "support-1" {
		t.Fatal("example contract changed")
	}
}

func TestConfigOnlyPolicyAndBackendChanges(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TENINT_DATABASE_URL", "postgresql://synthetic.invalid/tenint")
	t.Setenv("TENINT_BRIDGE_TOKEN", "synthetic-service-token")
	t.Setenv("TENINT_AUDIT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	configBytes, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "tenint.json"))
	if err != nil {
		t.Fatal(err)
	}
	policyBytes, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	var policy map[string]any
	if err := json.Unmarshal(configBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(policyBytes, &policy); err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("tenint.json", cfg)
	write("policy.json", policy)
	loaded, err := Load(filepath.Join(dir, "tenint.json"))
	if err != nil || loaded.Config.Adapter.Type != "postgres" {
		t.Fatalf("original config: %v", err)
	}
	roles := policy["roles"].(map[string]any)
	requester := roles["requester"].(map[string]any)
	requester["tools"] = []string{"search_tickets"}
	policy["revision"] = "narrowed-2"
	write("policy.json", policy)
	loaded, err = Load(filepath.Join(dir, "tenint.json"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Policy.Revision != "narrowed-2" {
		t.Fatal("policy revision did not change")
	}
	m := &core.Membership{Role: "requester", Ceiling: core.Own}
	if _, ok := core.Authorize(loaded.Policy, m, "get_ticket"); ok {
		t.Fatal("removed tool still allowed")
	}
	if _, ok := core.Authorize(loaded.Policy, m, "search_tickets"); !ok {
		t.Fatal("permitted tool denied")
	}
	requester["tools"] = []string{"search_tickets", "unsafe_tool"}
	write("policy.json", policy)
	if _, err := Load(filepath.Join(dir, "tenint.json")); err == nil {
		t.Fatal("invalid policy tool accepted")
	}
	requester["tools"] = []string{"search_tickets"}
	write("policy.json", policy)
	auth := cfg["auth"].(map[string]any)
	claims := auth["claims"].(map[string]any)
	claims["tenant"] = "/tenant_id"
	write("tenint.json", cfg)
	loaded, err = Load(filepath.Join(dir, "tenint.json"))
	if err != nil || loaded.Config.Auth.Claims.Tenant != "/tenant_id" {
		t.Fatalf("claim mapping change: %v", err)
	}
	cfg["adapter"] = map[string]any{"type": "bridge", "baseUrl": "https://synthetic.invalid", "tokenEnv": "TENINT_BRIDGE_TOKEN"}
	write("tenint.json", cfg)
	loaded, err = Load(filepath.Join(dir, "tenint.json"))
	if err != nil || loaded.Config.Adapter.Type != "bridge" || loaded.BackendSecret != "synthetic-service-token" {
		t.Fatalf("bridge config: %v", err)
	}
}
