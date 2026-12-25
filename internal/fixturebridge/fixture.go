package fixturebridge

import (
	"bytes"
	"encoding/json"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
)

type record struct {
	row          core.Row[core.Ticket]
	created      string
	replies      []core.PublicReply
	privateNotes []string
}

var records = []record{
	{row: core.Row[core.Ticket]{Tenant: "acme", Requester: "alice", TicketID: "AC-1", Data: core.Ticket{Summary: core.Summary{ID: "AC-1", Subject: "CSV import failed", Status: "open"}, Description: "The upload had an invalid date column."}}, created: "2026-01-03T00:00:00Z", replies: []core.PublicReply{{ID: "AR-1", CreatedAt: "2026-01-04T00:00:00Z", Body: "Use ISO dates and retry.", Public: true}}, privateNotes: []string{"ACME_INTERNAL_NOTE"}},
	{row: core.Row[core.Ticket]{Tenant: "acme", Requester: "bob", TicketID: "AC-2", Data: core.Ticket{Summary: core.Summary{ID: "AC-2", Subject: "CSV import failed", Status: "closed"}, Description: "A separate import was fixed."}}, created: "2026-01-02T00:00:00Z"},
	{row: core.Row[core.Ticket]{Tenant: "beta", Requester: "bea", TicketID: "BE-1", Data: core.Ticket{Summary: core.Summary{ID: "BE-1", Subject: "CSV import failed", Status: "open"}, Description: "BETA_FORBIDDEN_MARKER"}}, created: "2026-01-05T00:00:00Z"},
	{row: core.Row[core.Ticket]{Tenant: "gamma", Requester: "gary", TicketID: "GA-1", Data: core.Ticket{Summary: core.Summary{ID: "GA-1", Subject: "Another question", Status: "open"}, Description: "Gamma example."}}, created: "2026-01-01T00:00:00Z"},
}
var memberships = map[string]core.Membership{"alice|acme": {Role: "requester", Ceiling: core.Own}, "bob|acme": {Role: "requester", Ceiling: core.Own}, "admin|acme": {Role: "org_admin", Ceiling: core.Tenant}, "bea|beta": {Role: "requester", Ceiling: core.Own}, "gary|gamma": {Role: "requester", Ceiling: core.Own}}

func visible(c core.Context, r record) bool {
	return c.Tenant == r.row.Tenant && (c.Visibility == core.Tenant || c.Subject == r.row.Requester)
}
func Handler(token string) http.Handler {
	issuer := os.Getenv("TENINT_FIXTURE_ISSUER")
	if issuer == "" {
		issuer = "fixture"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) { respond(w, map[string]any{"version": 1, "ready": true}) })
	mux.HandleFunc("POST /v1/membership", func(w http.ResponseWriter, r *http.Request) {
		var p core.Principal
		if !decode(w, r, &p) {
			return
		}
		if core.ValidatePrincipal(p) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		m, ok := memberships[p.Subject+"|"+p.Tenant]
		if p.Issuer != issuer {
			ok = false
		}
		if !ok {
			respond(w, nil)
		} else {
			respond(w, m)
		}
	})
	type input struct {
		Context core.Context `json:"context"`
		Query   string       `json:"query"`
		ID      string       `json:"id"`
	}
	mux.HandleFunc("POST /v1/search", func(w http.ResponseWriter, r *http.Request) {
		var in input
		if !decode(w, r, &in) {
			return
		}
		if !validContext(in.Context) || !core.ValidQuery(in.Query) {
			http.Error(w, "invalid", 400)
			return
		}
		found := []record{}
		for _, item := range records {
			if visible(in.Context, item) && strings.Contains(strings.ToLower(item.row.Data.Subject), strings.ToLower(in.Query)) {
				found = append(found, item)
			}
		}
		sort.Slice(found, func(i, j int) bool {
			if found[i].created == found[j].created {
				return found[i].row.TicketID < found[j].row.TicketID
			}
			return found[i].created > found[j].created
		})
		out := []core.Row[core.Summary]{}
		for _, item := range found {
			if len(out) == 10 {
				break
			}
			out = append(out, core.Row[core.Summary]{Tenant: item.row.Tenant, Requester: item.row.Requester, TicketID: item.row.TicketID, Data: item.row.Data.Summary})
		}
		respond(w, out)
	})
	mux.HandleFunc("POST /v1/get", func(w http.ResponseWriter, r *http.Request) {
		var in input
		if !decode(w, r, &in) {
			return
		}
		if !validContext(in.Context) || !core.ValidID(in.ID) {
			http.Error(w, "invalid", 400)
			return
		}
		for _, item := range records {
			if item.row.TicketID == in.ID && visible(in.Context, item) {
				respond(w, item.row)
				return
			}
		}
		respond(w, nil)
	})
	mux.HandleFunc("POST /v1/replies", func(w http.ResponseWriter, r *http.Request) {
		var in input
		if !decode(w, r, &in) {
			return
		}
		if !validContext(in.Context) || !core.ValidID(in.ID) {
			http.Error(w, "invalid", 400)
			return
		}
		for _, item := range records {
			if item.row.TicketID == in.ID && visible(in.Context, item) {
				reply := item.replies
				if reply == nil {
					reply = []core.PublicReply{}
				}
				respond(w, core.Row[[]core.PublicReply]{Tenant: item.row.Tenant, Requester: item.row.Requester, TicketID: item.row.TicketID, Data: reply})
				return
			}
		}
		respond(w, nil)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", 401)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
func validContext(c core.Context) bool {
	return core.ValidatePrincipal(c.Principal) == nil && (c.Visibility == core.Own || c.Visibility == core.Tenant)
}
func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || config.CheckJSON(body) != nil {
		http.Error(w, "invalid", 400)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		http.Error(w, "invalid", 400)
		return false
	}
	return true
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
