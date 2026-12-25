// Package chatwootbridge maps a pinned Chatwoot database to Tenint's HTTPS bridge.
package chatwootbridge

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
)

// Identifiers are numeric Chatwoot IDs with explicit kinds. No email address or
// name is trusted as an identity key.
func principalIDs(p core.Principal, issuer string) (int64, int64, bool) {
	if p.Issuer != issuer || !strings.HasPrefix(p.Tenant, "cw-account:") {
		return 0, 0, false
	}
	account, err := positiveID(strings.TrimPrefix(p.Tenant, "cw-account:"))
	if err != nil {
		return 0, 0, false
	}
	parts := strings.Split(p.Subject, ":")
	if len(parts) != 2 || (parts[0] != "cw-contact" && parts[0] != "cw-user") {
		return 0, 0, false
	}
	id, err := positiveID(parts[1])
	return account, id, err == nil
}
func positiveID(v string) (int64, error) {
	if v == "" || v[0] == '0' {
		return 0, errors.New("invalid id")
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid id")
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, errors.New("invalid id")
	}
	return n, nil
}
func ticketID(account, conversation int64) string {
	return fmt.Sprintf("cw:%d:%d", account, conversation)
}
func conversationID(ticket string, account int64) (int64, error) {
	prefix := fmt.Sprintf("cw:%d:", account)
	if !strings.HasPrefix(ticket, prefix) {
		return 0, errors.New("wrong account")
	}
	return positiveID(strings.TrimPrefix(ticket, prefix))
}

type Store interface {
	Ready(context.Context) error
	Membership(context.Context, core.Principal) (*core.Membership, error)
	Search(context.Context, core.Context, string) ([]core.Row[core.Summary], error)
	Get(context.Context, core.Context, string) (*core.Row[core.Ticket], error)
	Replies(context.Context, core.Context, string) (*core.Row[[]core.PublicReply], error)
}

type SQLStore struct {
	Pool   *pgxpool.Pool
	Issuer string
}

func (s *SQLStore) Ready(ctx context.Context) error { return s.Pool.Ping(ctx) }
func (s *SQLStore) snapshot(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *SQLStore) membership(ctx context.Context, tx pgx.Tx, p core.Principal) (*core.Membership, error) {
	account, id, ok := principalIDs(p, s.Issuer)
	if !ok {
		return nil, nil
	}
	if strings.HasPrefix(p.Subject, "cw-contact:") {
		var present bool
		err := tx.QueryRow(ctx, `SELECT true FROM contacts c JOIN accounts a ON a.id=c.account_id WHERE c.id=$1 AND c.account_id=$2 AND c.blocked=false AND a.status=0`, id, account).Scan(&present)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return &core.Membership{Role: "requester", Ceiling: core.Own}, nil
	}
	var role int
	err := tx.QueryRow(ctx, `SELECT au.role FROM account_users au JOIN accounts a ON a.id=au.account_id WHERE au.user_id=$1 AND au.account_id=$2 AND a.status=0`, id, account).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if role == 1 {
		return &core.Membership{Role: "org_admin", Ceiling: core.Tenant}, nil
	}
	if role == 0 {
		return &core.Membership{Role: "agent", Ceiling: core.Tenant}, nil
	}
	return nil, nil
}
func (s *SQLStore) Membership(ctx context.Context, p core.Principal) (m *core.Membership, err error) {
	err = s.snapshot(ctx, func(tx pgx.Tx) error { var e error; m, e = s.membership(ctx, tx, p); return e })
	return
}
func (s *SQLStore) authorize(ctx context.Context, tx pgx.Tx, c core.Context) (int64, int64, bool, bool, error) {
	account, id, ok := principalIDs(c.Principal, s.Issuer)
	if !ok || c.Visibility != core.Own && c.Visibility != core.Tenant {
		return 0, 0, false, false, nil
	}
	m, err := s.membership(ctx, tx, c.Principal)
	if err != nil || m == nil {
		return 0, 0, false, false, err
	}
	if c.Visibility == core.Tenant && m.Ceiling != core.Tenant {
		return 0, 0, false, false, nil
	}
	// An agent's "own" visibility has no contact identity; fail closed.
	if c.Visibility == core.Own && !strings.HasPrefix(c.Subject, "cw-contact:") {
		return 0, 0, false, false, nil
	}
	return account, id, m.Role == "agent", true, nil
}
func escapeLike(q string) string {
	q = strings.ReplaceAll(q, `\`, `\\`)
	q = strings.ReplaceAll(q, `%`, `\%`)
	return strings.ReplaceAll(q, `_`, `\_`)
}
func status(n int) (string, error) {
	switch n {
	case 0:
		return "open", nil
	case 1:
		return "closed", nil
	case 2:
		return "pending", nil
	case 3:
		return "snoozed", nil
	}
	return "", errors.New("unknown Chatwoot status")
}

// Subject and public description are the first public incoming text message.
// Search filters by account and owner before ordering or limiting.
const subjectJoin = ` JOIN contacts owner_contact ON owner_contact.id=c.contact_id AND owner_contact.account_id=c.account_id AND owner_contact.blocked=false JOIN LATERAL (SELECT m.content FROM messages m WHERE m.account_id=c.account_id AND m.conversation_id=c.id AND m.message_type=0 AND m.private=false AND m.content_type=0 AND m.content IS NOT NULL AND m.content<>'' ORDER BY m.created_at,m.id LIMIT 1) first_message ON true `

func (s *SQLStore) Search(ctx context.Context, c core.Context, q string) (out []core.Row[core.Summary], err error) {
	out = []core.Row[core.Summary]{}
	err = s.snapshot(ctx, func(tx pgx.Tx) error {
		account, owner, inboxRestricted, ok, e := s.authorize(ctx, tx, c)
		if e != nil {
			return e
		}
		if !ok {
			return nil
		}
		rows, e := tx.Query(ctx, `SELECT c.id,c.contact_id,c.status,first_message.content FROM conversations c`+subjectJoin+`WHERE c.account_id=$1 AND ($2::bool=false OR c.contact_id=$3) AND first_message.content ILIKE $4 ESCAPE '\' AND ($5::bool=false OR EXISTS (SELECT 1 FROM inbox_members im WHERE im.inbox_id=c.inbox_id AND im.user_id=$3)) ORDER BY c.created_at DESC,c.id ASC LIMIT 10`, account, c.Visibility == core.Own, owner, "%"+escapeLike(q)+"%", inboxRestricted)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var cid, contact int64
			var st int
			var subject string
			if e = rows.Scan(&cid, &contact, &st, &subject); e != nil {
				return e
			}
			label, e := status(st)
			if e != nil {
				return e
			}
			id := ticketID(account, cid)
			out = append(out, core.Row[core.Summary]{Tenant: c.Tenant, Requester: fmt.Sprintf("cw-contact:%d", contact), TicketID: id, Data: core.Summary{ID: id, Subject: subject, Status: label}})
		}
		return rows.Err()
	})
	return
}
func (s *SQLStore) parent(ctx context.Context, tx pgx.Tx, c core.Context, id string) (core.Row[core.Ticket], bool, error) {
	account, owner, inboxRestricted, ok, e := s.authorize(ctx, tx, c)
	if e != nil || !ok {
		return core.Row[core.Ticket]{}, false, e
	}
	cid, e := conversationID(id, account)
	if e != nil {
		return core.Row[core.Ticket]{}, false, nil
	}
	var contact int64
	var st int
	var subject string
	e = tx.QueryRow(ctx, `SELECT c.contact_id,c.status,first_message.content FROM conversations c`+subjectJoin+`WHERE c.id=$1 AND c.account_id=$2 AND ($3::bool=false OR c.contact_id=$4) AND ($5::bool=false OR EXISTS (SELECT 1 FROM inbox_members im WHERE im.inbox_id=c.inbox_id AND im.user_id=$4))`, cid, account, c.Visibility == core.Own, owner, inboxRestricted).Scan(&contact, &st, &subject)
	if errors.Is(e, pgx.ErrNoRows) {
		return core.Row[core.Ticket]{}, false, nil
	}
	if e != nil {
		return core.Row[core.Ticket]{}, false, e
	}
	label, e := status(st)
	if e != nil {
		return core.Row[core.Ticket]{}, false, e
	}
	return core.Row[core.Ticket]{Tenant: c.Tenant, Requester: fmt.Sprintf("cw-contact:%d", contact), TicketID: id, Data: core.Ticket{Summary: core.Summary{ID: id, Subject: subject, Status: label}, Description: subject}}, true, nil
}
func (s *SQLStore) Get(ctx context.Context, c core.Context, id string) (out *core.Row[core.Ticket], err error) {
	err = s.snapshot(ctx, func(tx pgx.Tx) error {
		r, ok, e := s.parent(ctx, tx, c, id)
		if ok {
			out = &r
		}
		return e
	})
	return
}
func (s *SQLStore) Replies(ctx context.Context, c core.Context, id string) (out *core.Row[[]core.PublicReply], err error) {
	err = s.snapshot(ctx, func(tx pgx.Tx) error {
		parent, ok, e := s.parent(ctx, tx, c, id)
		if e != nil || !ok {
			return e
		}
		account, _, _ := principalIDs(c.Principal, s.Issuer)
		cid, _ := conversationID(id, account)
		rows, e := tx.Query(ctx, `SELECT id,created_at,content FROM (SELECT m.id,m.created_at,m.content FROM messages m WHERE m.account_id=$1 AND m.conversation_id=$2 AND m.message_type=1 AND m.private=false AND m.content_type=0 AND m.content IS NOT NULL AND m.content<>'' ORDER BY m.created_at DESC,m.id DESC LIMIT 20) recent ORDER BY created_at,id`, account, cid)
		if e != nil {
			return e
		}
		defer rows.Close()
		data := []core.PublicReply{}
		for rows.Next() {
			var mid int64
			var at time.Time
			var body string
			if e = rows.Scan(&mid, &at, &body); e != nil {
				return e
			}
			data = append(data, core.PublicReply{ID: fmt.Sprintf("cw-msg:%d", mid), CreatedAt: at.UTC().Format(time.RFC3339Nano), Body: body, Public: true})
		}
		if e = rows.Err(); e != nil {
			return e
		}
		out = &core.Row[[]core.PublicReply]{Tenant: parent.Tenant, Requester: parent.Requester, TicketID: id, Data: data}
		return nil
	})
	return
}

type Handler struct {
	Store Store
	Token string
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+h.Token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" && r.URL.Path == "/v1/health" {
		if h.Store.Ready(ctx) != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		respond(w, map[string]any{"version": 1, "ready": true})
		return
	}
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	var result any
	switch r.URL.Path {
	case "/v1/membership":
		var p core.Principal
		if !decode(w, r, &p) || core.ValidatePrincipal(p) != nil {
			return
		}
		v, e := h.Store.Membership(r.Context(), p)
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		result = v
	case "/v1/search", "/v1/get", "/v1/replies":
		var in struct {
			Context core.Context `json:"context"`
			Query   string       `json:"query"`
			ID      string       `json:"id"`
		}
		if !decode(w, r, &in) {
			return
		}
		if core.ValidatePrincipal(in.Context.Principal) != nil || in.Context.Visibility != core.Own && in.Context.Visibility != core.Tenant {
			http.Error(w, "invalid", 400)
			return
		}
		var e error
		switch r.URL.Path {
		case "/v1/search":
			if !core.ValidQuery(in.Query) || in.ID != "" {
				http.Error(w, "invalid", 400)
				return
			}
			result, e = h.Store.Search(r.Context(), in.Context, in.Query)
		case "/v1/get":
			if !core.ValidID(in.ID) || in.Query != "" {
				http.Error(w, "invalid", 400)
				return
			}
			result, e = h.Store.Get(r.Context(), in.Context, in.ID)
		case "/v1/replies":
			if !core.ValidID(in.ID) || in.Query != "" {
				http.Error(w, "invalid", 400)
				return
			}
			result, e = h.Store.Replies(r.Context(), in.Context, in.ID)
		}
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	respond(w, result)
}
func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	defer r.Body.Close()
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil || config.CheckJSON(b) != nil {
		http.Error(w, "invalid", 400)
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		http.Error(w, "invalid", 400)
		return false
	}
	return true
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
