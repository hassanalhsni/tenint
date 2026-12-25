package audit

import (
	"encoding/base64"
	"encoding/json"
	"github.com/tenint/tenint/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditRedactionAndReport(t *testing.T) {
	dir := t.TempDir()
	sink, e := New(base64.StdEncoding.EncodeToString(make([]byte, 32)), dir)
	if e != nil {
		t.Fatal(e)
	}
	sink.stdout = &strings.Builder{}
	principal := core.Principal{Issuer: "issuer", Subject: "alice", Tenant: "alpha"}
	event := Event{TraceID: UUID(), Operation: "tools/call", Decision: "deny", Reason: "INVALID_TOKEN", Policy: "test", Rows: 0, LatencyMs: 2.4}
	if e = sink.Write(event, &principal); e != nil {
		t.Fatal(e)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "tenint-*.ndjson"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	raw, e := os.ReadFile(files[0])
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), "alice") || strings.Contains(string(raw), "alpha") || strings.Contains(string(raw), "issuer") {
		t.Fatal("identity leaked")
	}
	var saved Event
	if e = json.Unmarshal(raw, &saved); e != nil {
		t.Fatal(e)
	}
	if saved.Actor == nil || saved.Tenant == nil {
		t.Fatal("missing pseudonyms")
	}
	output := filepath.Join(dir, "report.html")
	count, e := Report(dir, output)
	if e != nil || count != 1 {
		t.Fatal(count, e)
	}
	html, _ := os.ReadFile(output)
	if !strings.Contains(string(html), "deny / INVALID_TOKEN / none") || strings.Contains(string(html), saved.EventID) {
		t.Fatal("invalid report")
	}
	if e = os.WriteFile(files[0], []byte(`{"v":1,"secret":"oops"}`+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Report(dir, output); e == nil {
		t.Fatal("accepted invalid event")
	}
}
