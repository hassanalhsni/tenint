package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestModelRequestUsesOnlyModelKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path: %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer model-key" {
			t.Errorf("authorization: %s", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "done"}}}})
	}))
	defer server.Close()
	out, err := complete(context.Background(), server.Client(), server.URL+"/v1", "model-key", "mock-model", []message{{Role: "user", Content: "hello"}}, nil)
	if err != nil || out.Content != "done" {
		t.Fatal(out, err)
	}
}
func TestDeepSeekFlashLive(t *testing.T) {
	path := os.Getenv("TENINT_TEST_DEEPSEEK_KEY_FILE")
	if path == "" {
		t.Skip("set TENINT_TEST_DEEPSEEK_KEY_FILE for the optional live model request")
	}
	secret, err := readAPIKeyFile(path)
	if err != nil {
		t.Fatal("cannot read test model key file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	tools := []map[string]any{{"type": "function", "function": map[string]any{"name": "search_tickets", "description": "Search authorized tickets", "parameters": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}}, "required": []string{"query"}}}}}
	_, err = complete(ctx, http.DefaultClient, "https://api.deepseek.com", secret, "deepseek-flash", []message{{Role: "user", Content: "Say hello briefly."}}, tools)
	if err != nil {
		t.Fatal(err)
	}
}
func TestReadAPIKeyFile(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		valid       bool
	}{
		{"sk-test-token\n", "sk-test-token", true},
		{"Synthetic label: sk-test-token\n", "sk-test-token", true},
		{"invalid key with spaces", "", false},
	} {
		path := t.TempDir() + "/key.txt"
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readAPIKeyFile(path)
		if (err == nil) != tc.valid || got != tc.want {
			t.Fatalf("key file parsing failed: valid=%v", tc.valid)
		}
	}
}
func TestMockModelUsesAuthorizedToolData(t *testing.T) {
	first, err := complete(context.Background(), nil, "mock", "", "mock", []message{{Role: "system"}, {Role: "user"}}, nil)
	if err != nil || len(first.ToolCalls) != 1 || first.ToolCalls[0].Function.Name != "get_ticket" {
		t.Fatal(first, err)
	}
	answer, err := complete(context.Background(), nil, "mock", "", "mock", []message{{Role: "system"}, {Role: "user"}, first, {Role: "tool", Content: `{"description":"The upload had an invalid date column."}`}}, nil)
	if err != nil || answer.Content != "The import failed because the upload had an invalid date column." {
		t.Fatal(answer, err)
	}
}
