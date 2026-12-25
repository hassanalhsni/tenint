package config

import (
	"encoding/base64"
	"path/filepath"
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
