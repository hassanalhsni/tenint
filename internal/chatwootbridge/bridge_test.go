package chatwootbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tenint/tenint/internal/core"
)

type fakeStore struct{ fail bool }

func (f fakeStore) Ready(context.Context) error {
	if f.fail {
		return errors.New("down")
	}
	return nil
}
func (f fakeStore) Membership(_ context.Context, p core.Principal) (*core.Membership, error) {
	if f.fail {
		return nil, errors.New("down")
	}
	if p.Subject == "cw-contact:1" && p.Tenant == "cw-account:2" {
		return &core.Membership{Role: "requester", Ceiling: core.Own}, nil
	}
	return nil, nil
}
func (f fakeStore) Search(_ context.Context, c core.Context, q string) ([]core.Row[core.Summary], error) {
	if f.fail {
		return nil, errors.New("down")
	}
	return []core.Row[core.Summary]{}, nil
}
func (f fakeStore) Get(_ context.Context, c core.Context, id string) (*core.Row[core.Ticket], error) {
	if f.fail {
		return nil, errors.New("down")
	}
	return nil, nil
}
func (f fakeStore) Replies(_ context.Context, c core.Context, id string) (*core.Row[[]core.PublicReply], error) {
	if f.fail {
		return nil, errors.New("down")
	}
	return nil, nil
}
func req(t *testing.T, h http.Handler, path, body string, token string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Authorization", token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestPrincipalMapping(t *testing.T) {
	a, id, ok := principalIDs(core.Principal{Issuer: "issuer", Subject: "cw-contact:42", Tenant: "cw-account:3"}, "issuer")
	if !ok || a != 3 || id != 42 {
		t.Fatal(a, id, ok)
	}
	for _, p := range []core.Principal{
		{Issuer: "wrong", Subject: "cw-contact:42", Tenant: "cw-account:3"},
		{Issuer: "issuer", Subject: "cw-contact:0", Tenant: "cw-account:3"},
		{Issuer: "issuer", Subject: "cw-contact:42", Tenant: "cw-account:03"},
		{Issuer: "issuer", Subject: "cw-user:1:2", Tenant: "cw-account:3"},
	} {
		if _, _, ok = principalIDs(p, "issuer"); ok {
			t.Fatalf("accepted %+v", p)
		}
	}
	if n, e := conversationID(ticketID(3, 99), 3); e != nil || n != 99 {
		t.Fatal(n, e)
	}
	if _, e := conversationID("cw:4:99", 3); e == nil {
		t.Fatal("cross tenant ticket accepted")
	}
}
func TestBridgeHTTP(t *testing.T) {
	h := Handler{Store: fakeStore{}, Token: "bridge-secret"}
	p := `{"issuer":"issuer","subject":"cw-contact:1","tenant":"cw-account:2"}`
	w := req(t, h, "/v1/membership", p, "Bearer bridge-secret")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var m core.Membership
	if json.Unmarshal(w.Body.Bytes(), &m) != nil || m.Role != "requester" {
		t.Fatal(w.Body.String())
	}
	w = req(t, h, "/v1/membership", p, "Bearer wrong")
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	w = req(t, h, "/v1/membership", strings.Replace(p, `"issuer":"issuer"`, `"issuer":"issuer","issuer":"issuer"`, 1), "Bearer bridge-secret")
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = req(t, h, "/v1/get", `{"context":{"issuer":"issuer","subject":"cw-contact:1","tenant":"cw-account:2","visibility":"own"},"id":"cw:2:9"}`, "Bearer bridge-secret")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "null" {
		t.Fatal(w.Code, w.Body.String())
	}
	w = req(t, Handler{Store: fakeStore{fail: true}, Token: "bridge-secret"}, "/v1/membership", p, "Bearer bridge-secret")
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
	big := bytes.Repeat([]byte("x"), 65<<10)
	w = req(t, h, "/v1/membership", string(big), "Bearer bridge-secret")
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
}
func TestLikeEscaping(t *testing.T) {
	if escapeLike(`a%b_c\d`) != `a\%b\_c\\d` {
		t.Fatal("LIKE escaping")
	}
}
