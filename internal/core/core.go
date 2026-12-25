package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrInvalidResult = errors.New("INVALID_RESULT")
var ErrNotFound = errors.New("NOT_FOUND")
var ErrInvalidInput = errors.New("INVALID_INPUT")

type Principal struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
	Tenant  string `json:"tenant"`
}
type Visibility string

const (
	Own    Visibility = "own"
	Tenant Visibility = "tenant"
)

type Context struct {
	Principal
	Visibility Visibility `json:"visibility"`
}

func (c Context) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Issuer     string     `json:"issuer"`
		Subject    string     `json:"subject"`
		Tenant     string     `json:"tenant"`
		Visibility Visibility `json:"visibility"`
	}{c.Issuer, c.Subject, c.Tenant, c.Visibility})
}

type Membership struct {
	Role    string     `json:"role"`
	Ceiling Visibility `json:"ceiling"`
}
type Role struct {
	Visibility Visibility `json:"visibility"`
	Tools      []string   `json:"tools"`
}
type Policy struct {
	Version  int             `json:"version"`
	Revision string          `json:"revision"`
	Roles    map[string]Role `json:"roles"`
}
type Summary struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Status  string `json:"status"`
}
type Ticket struct {
	Summary
	Description string `json:"description"`
}

func (t Ticket) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID          string `json:"id"`
		Subject     string `json:"subject"`
		Status      string `json:"status"`
		Description string `json:"description"`
	}{t.ID, t.Subject, t.Status, t.Description})
}

type PublicReply struct {
	ID        string `json:"id"`
	CreatedAt string `json:"createdAt"`
	Body      string `json:"body"`
	Public    bool   `json:"public"`
}
type Reply struct {
	ID        string `json:"id"`
	CreatedAt string `json:"createdAt"`
	Body      string `json:"body"`
}
type Row[T any] struct {
	Tenant    string `json:"tenant"`
	Requester string `json:"requester"`
	TicketID  string `json:"ticketId"`
	Data      T      `json:"data"`
}
type Adapter interface {
	Check(context.Context) error
	WithRequest(context.Context, Principal, func(Adapter) error) error
	SetVisibility(context.Context, Visibility) error
	Membership(context.Context, Principal) (*Membership, error)
	Search(context.Context, Context, string) ([]Row[Summary], error)
	Get(context.Context, Context, string) (*Row[Ticket], error)
	Replies(context.Context, Context, string) (*Row[[]PublicReply], error)
	Close() error
}

var ToolNames = []string{"search_tickets", "get_ticket", "list_replies"}

func KnownTool(name string) bool {
	for _, v := range ToolNames {
		if v == name {
			return true
		}
	}
	return false
}
func ValidID(v string) bool {
	return v != "" && strings.TrimSpace(v) == v && utf8.RuneCountInString(v) <= 128 && utf8.ValidString(v)
}
func ValidQuery(v string) bool {
	return strings.TrimSpace(v) != "" && utf8.RuneCountInString(v) <= 200 && utf8.ValidString(v)
}
func ValidatePolicy(p Policy) error {
	if p.Version != 1 || len(p.Revision) < 1 || len(p.Revision) > 64 || p.Roles == nil {
		return ErrInvalidInput
	}
	for _, r := range p.Revision {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return ErrInvalidInput
		}
	}
	for _, role := range p.Roles {
		if (role.Visibility != Own && role.Visibility != Tenant) || role.Tools == nil {
			return ErrInvalidInput
		}
		for _, tool := range role.Tools {
			if !KnownTool(tool) {
				return ErrInvalidInput
			}
		}
	}
	return nil
}
func Authorize(p Policy, m *Membership, tool string) (Visibility, bool) {
	if m == nil || (m.Ceiling != Own && m.Ceiling != Tenant) {
		return "", false
	}
	role, ok := p.Roles[m.Role]
	if !ok {
		return "", false
	}
	if tool != "" {
		allowed := false
		for _, t := range role.Tools {
			if t == tool {
				allowed = true
			}
		}
		if !allowed {
			return "", false
		}
	}
	if role.Visibility == Own || m.Ceiling == Own {
		return Own, true
	}
	return Tenant, true
}
func validateOwner[T any](c Context, r Row[T], id string) error {
	if r.Tenant != c.Tenant || c.Visibility == Own && r.Requester != c.Subject || id != "" && r.TicketID != id {
		return ErrInvalidResult
	}
	return nil
}
func ProjectSearch(c Context, rows []Row[Summary]) ([]Summary, error) {
	if len(rows) > 10 {
		return nil, ErrInvalidResult
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		if err := validateOwner(c, r, r.Data.ID); err != nil {
			return nil, err
		}
		if !ValidID(r.Data.ID) {
			return nil, ErrInvalidResult
		}
		out = append(out, r.Data)
	}
	return out, nil
}
func ProjectTicket(c Context, r *Row[Ticket], id string) (*Ticket, error) {
	if r == nil {
		return nil, ErrNotFound
	}
	if err := validateOwner(c, *r, id); err != nil {
		return nil, err
	}
	if r.Data.ID != id || !ValidID(r.Data.ID) {
		return nil, ErrInvalidResult
	}
	return &r.Data, nil
}
func ProjectReplies(c Context, r *Row[[]PublicReply], id string) ([]Reply, error) {
	if r == nil {
		return nil, ErrNotFound
	}
	if err := validateOwner(c, *r, id); err != nil {
		return nil, err
	}
	if len(r.Data) > 20 {
		return nil, ErrInvalidResult
	}
	out := make([]Reply, 0, len(r.Data))
	for _, v := range r.Data {
		if !v.Public || !ValidID(v.ID) {
			return nil, ErrInvalidResult
		}
		if _, err := time.Parse(time.RFC3339Nano, v.CreatedAt); err != nil {
			return nil, ErrInvalidResult
		}
		out = append(out, Reply{v.ID, v.CreatedAt, v.Body})
	}
	return out, nil
}
func ValidateArgs(tool string, raw json.RawMessage) (string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", ErrInvalidInput
	}
	var key string
	switch tool {
	case "search_tickets":
		key = "query"
	case "get_ticket":
		key = "id"
	case "list_replies":
		key = "ticket_id"
	default:
		return "", ErrInvalidInput
	}
	if len(obj) != 1 {
		return "", ErrInvalidInput
	}
	value, ok := obj[key]
	if !ok {
		return "", ErrInvalidInput
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return "", ErrInvalidInput
	}
	if key == "query" {
		if !ValidQuery(s) {
			return "", ErrInvalidInput
		}
	} else if !ValidID(s) {
		return "", ErrInvalidInput
	}
	return s, nil
}
func SafeError(err error) string {
	switch {
	case errors.Is(err, ErrNotFound):
		return "NOT_FOUND"
	case errors.Is(err, ErrInvalidInput):
		return "INVALID_INPUT"
	case errors.Is(err, ErrInvalidResult):
		return "INVALID_RESULT"
	default:
		return "UNAVAILABLE"
	}
}
func ValidatePrincipal(p Principal) error {
	if p.Issuer == "" || p.Subject == "" || p.Tenant == "" {
		return fmt.Errorf("invalid principal")
	}
	return nil
}
