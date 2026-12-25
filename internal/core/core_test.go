package core

import (
	"encoding/json"
	"testing"
)

func testPolicy() Policy {
	return Policy{Version: 1, Revision: "test-1", Roles: map[string]Role{"requester": {Visibility: Own, Tools: []string{"search_tickets", "get_ticket"}}, "admin": {Visibility: Tenant, Tools: ToolNames}}}
}
func TestAuthorization(t *testing.T) {
	p := testPolicy()
	cases := []struct {
		m     Membership
		tool  string
		want  Visibility
		allow bool
	}{{Membership{"admin", Own}, "get_ticket", Own, true}, {Membership{"requester", Tenant}, "get_ticket", Own, true}, {Membership{"requester", Tenant}, "list_replies", "", false}, {Membership{"unknown", Tenant}, "get_ticket", "", false}}
	for _, c := range cases {
		got, ok := Authorize(p, &c.m, c.tool)
		if got != c.want || ok != c.allow {
			t.Fatalf("got %q,%v want %q,%v", got, ok, c.want, c.allow)
		}
	}
}
func TestProjectionIsolation(t *testing.T) {
	c := Context{Principal: Principal{Issuer: "fixture", Subject: "alice", Tenant: "alpha"}, Visibility: Own}
	if _, e := ProjectSearch(c, []Row[Summary]{{Tenant: "beta", Requester: "alice", TicketID: "T1", Data: Summary{"T1", "Hi", "open"}}}); e == nil {
		t.Fatal("foreign tenant accepted")
	}
	if _, e := ProjectTicket(c, &Row[Ticket]{Tenant: "alpha", Requester: "bob", TicketID: "T1", Data: Ticket{Summary: Summary{"T1", "Hi", "open"}, Description: "Public"}}, "T1"); e == nil {
		t.Fatal("peer ticket accepted")
	}
	if _, e := ProjectReplies(c, &Row[[]PublicReply]{Tenant: "alpha", Requester: "alice", TicketID: "T1", Data: []PublicReply{{ID: "R1", CreatedAt: "2026-01-01T00:00:00Z", Body: "hi", Public: false}}}, "T1"); e == nil {
		t.Fatal("private reply accepted")
	}
	out, e := ProjectReplies(c, &Row[[]PublicReply]{Tenant: "alpha", Requester: "alice", TicketID: "T1", Data: []PublicReply{{ID: "R1", CreatedAt: "2026-01-01T00:00:00Z", Body: "hi", Public: true}}}, "T1")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(out)
	if string(b) != `[{"id":"R1","createdAt":"2026-01-01T00:00:00Z","body":"hi"}]` {
		t.Fatal(string(b))
	}
}
func FuzzProjectionTenant(f *testing.F) {
	f.Add("beta")
	f.Add("gamma")
	f.Fuzz(func(t *testing.T, tenant string) {
		if tenant == "alpha" {
			return
		}
		c := Context{Principal: Principal{Subject: "alice", Tenant: "alpha"}, Visibility: Own}
		_, err := ProjectSearch(c, []Row[Summary]{{Tenant: tenant, Requester: "alice", TicketID: "T1", Data: Summary{ID: "T1"}}})
		if err == nil {
			t.Fatal("cross-tenant row accepted")
		}
	})
}
