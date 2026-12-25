package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tenint/tenint/internal/core"
)

type Adapter struct {
	pool *pgxpool.Pool
	tx   pgx.Tx
}

func New(ctx context.Context, dsn string) (*Adapter, error) {
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		return nil, e
	}
	return &Adapter{pool: pool}, nil
}
func (a *Adapter) Check(ctx context.Context) error {
	conn, e := a.pool.Acquire(ctx)
	if e != nil {
		return e
	}
	defer conn.Release()
	tx, e := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var version int
	if e = tx.QueryRow(ctx, "SELECT version FROM tenint_migrations ORDER BY version DESC LIMIT 1").Scan(&version); e != nil || version != 1 {
		return errors.New("UNAVAILABLE")
	}
	var owner, writable, rls bool
	e = tx.QueryRow(ctx, `SELECT coalesce(bool_or(pg_has_role(current_user,c.relowner,'USAGE')),false),coalesce(bool_or(has_table_privilege(current_user,c.oid,'INSERT, UPDATE, DELETE')),false),coalesce(bool_and(c.relrowsecurity AND c.relforcerowsecurity),false) FROM pg_class c WHERE c.relname = ANY($1)`, []string{"memberships", "tickets", "replies"}).Scan(&owner, &writable, &rls)
	if e != nil || owner || writable || !rls {
		return errors.New("UNAVAILABLE")
	}
	var elevated, readable bool
	e = tx.QueryRow(ctx, `SELECT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb), (SELECT bool_and(has_table_privilege(current_user,c.oid,'SELECT')) FROM pg_class c WHERE c.relname=ANY($1)) FROM pg_roles WHERE rolname=current_user`, []string{"memberships", "tickets", "replies"}).Scan(&elevated, &readable)
	if e != nil || elevated || !readable {
		return errors.New("UNAVAILABLE")
	}
	var policyCount int
	e = tx.QueryRow(ctx, `SELECT count(*) FROM pg_policies WHERE (tablename,policyname) IN (('memberships','membership_read'),('tickets','ticket_read'),('replies','reply_read'))`).Scan(&policyCount)
	if e != nil || policyCount != 3 {
		return errors.New("UNAVAILABLE")
	}
	e = tx.QueryRow(ctx, `SELECT count(*) FROM pg_policies WHERE schemaname=current_schema() AND tablename=ANY($1)`, []string{"memberships", "tickets", "replies"}).Scan(&policyCount)
	if e != nil || policyCount != 3 {
		return errors.New("UNAVAILABLE")
	}
	var one int
	e = tx.QueryRow(ctx, "SELECT 1 FROM tickets LIMIT 1").Scan(&one)
	if !errors.Is(e, pgx.ErrNoRows) {
		return errors.New("UNAVAILABLE")
	}
	return nil
}
func (a *Adapter) WithRequest(ctx context.Context, p core.Principal, fn func(core.Adapter) error) error {
	conn, e := a.pool.Acquire(ctx)
	if e != nil {
		return e
	}
	defer conn.Release()
	tx, e := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	_, e = tx.Exec(ctx, `SELECT set_config('tenint.issuer',$1,true),set_config('tenint.subject',$2,true),set_config('tenint.tenant',$3,true)`, p.Issuer, p.Subject, p.Tenant)
	if e != nil {
		return e
	}
	bound := &Adapter{pool: a.pool, tx: tx}
	if e = fn(bound); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (a *Adapter) SetVisibility(ctx context.Context, v core.Visibility) error {
	_, e := a.tx.Exec(ctx, "SELECT set_config('tenint.visibility',$1,true)", string(v))
	return e
}
func (a *Adapter) Membership(ctx context.Context, p core.Principal) (*core.Membership, error) {
	var m core.Membership
	e := a.tx.QueryRow(ctx, "SELECT role,ceiling FROM memberships WHERE issuer=$1 AND subject=$2 AND tenant=$3 AND active=true", p.Issuer, p.Subject, p.Tenant).Scan(&m.Role, &m.Ceiling)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &m, nil
}
func (a *Adapter) Search(ctx context.Context, c core.Context, q string) ([]core.Row[core.Summary], error) {
	rows, e := a.tx.Query(ctx, `SELECT tenant,requester,id,subject,status FROM tickets WHERE tenant=$1 AND subject ILIKE '%' || replace(replace(replace($2,'\','\\'),'%','\%'),'_','\_') || '%' ESCAPE '\' ORDER BY created_at DESC,id ASC LIMIT 10`, c.Tenant, q)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []core.Row[core.Summary]{}
	for rows.Next() {
		var r core.Row[core.Summary]
		if e = rows.Scan(&r.Tenant, &r.Requester, &r.TicketID, &r.Data.Subject, &r.Data.Status); e != nil {
			return nil, e
		}
		r.Data.ID = r.TicketID
		out = append(out, r)
	}
	return out, rows.Err()
}
func (a *Adapter) Get(ctx context.Context, c core.Context, id string) (*core.Row[core.Ticket], error) {
	var r core.Row[core.Ticket]
	e := a.tx.QueryRow(ctx, "SELECT tenant,requester,id,subject,status,description FROM tickets WHERE tenant=$1 AND id=$2", c.Tenant, id).Scan(&r.Tenant, &r.Requester, &r.TicketID, &r.Data.Subject, &r.Data.Status, &r.Data.Description)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	r.Data.ID = r.TicketID
	return &r, nil
}
func (a *Adapter) Replies(ctx context.Context, c core.Context, id string) (*core.Row[[]core.PublicReply], error) {
	var r core.Row[[]core.PublicReply]
	e := a.tx.QueryRow(ctx, "SELECT tenant,requester,id FROM tickets WHERE tenant=$1 AND id=$2", c.Tenant, id).Scan(&r.Tenant, &r.Requester, &r.TicketID)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	rows, e := a.tx.Query(ctx, `SELECT id,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),body,public FROM replies WHERE tenant=$1 AND ticket_id=$2 AND public=true ORDER BY created_at DESC,id DESC LIMIT 20`, c.Tenant, id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	r.Data = []core.PublicReply{}
	for rows.Next() {
		var v core.PublicReply
		if e = rows.Scan(&v.ID, &v.CreatedAt, &v.Body, &v.Public); e != nil {
			return nil, e
		}
		r.Data = append(r.Data, v)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	for i, j := 0, len(r.Data)-1; i < j; i, j = i+1, j-1 {
		r.Data[i], r.Data[j] = r.Data[j], r.Data[i]
	}
	return &r, nil
}
func (a *Adapter) Close() error {
	if a.pool != nil {
		a.pool.Close()
	}
	return nil
}
