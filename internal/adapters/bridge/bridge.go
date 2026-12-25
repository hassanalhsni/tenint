package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"github.com/tenint/tenint/internal/tlsroots"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type Adapter struct {
	base   *url.URL
	token  string
	client *http.Client
}

func New(c config.Adapter, token string) (*Adapter, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("invalid bridge URL")
	}
	client, e := tlsroots.Client()
	if e != nil {
		return nil, e
	}
	return &Adapter{u, token, client}, nil
}
func (a *Adapter) call(ctx context.Context, path string, input any, out any) error {
	u := a.base.ResolveReference(&url.URL{Path: path})
	var body io.Reader
	if input != nil {
		b, e := json.Marshal(input)
		if e != nil {
			return e
		}
		body = bytes.NewReader(b)
	}
	method := "GET"
	if input != nil {
		method = "POST"
	}
	req, e := http.NewRequestWithContext(ctx, method, u.String(), body)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, e := a.client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") || res.ContentLength > 1<<20 {
		return errors.New("UNAVAILABLE")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return errors.New("UNAVAILABLE")
	}
	if e = config.CheckJSON(b); e != nil {
		return e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}
func (a *Adapter) Check(ctx context.Context) error {
	var v struct {
		Version int  `json:"version"`
		Ready   bool `json:"ready"`
	}
	if e := a.call(ctx, "/v1/health", nil, &v); e != nil {
		return e
	}
	if v.Version != 1 || !v.Ready {
		return errors.New("UNAVAILABLE")
	}
	return nil
}
func (a *Adapter) WithRequest(_ context.Context, _ core.Principal, fn func(core.Adapter) error) error {
	return fn(a)
}
func (a *Adapter) SetVisibility(context.Context, core.Visibility) error { return nil }
func (a *Adapter) Membership(ctx context.Context, p core.Principal) (*core.Membership, error) {
	var v *core.Membership
	if e := a.call(ctx, "/v1/membership", p, &v); e != nil {
		return nil, e
	}
	if v != nil && (v.Role == "" || v.Ceiling != core.Own && v.Ceiling != core.Tenant) {
		return nil, core.ErrInvalidResult
	}
	return v, nil
}
func (a *Adapter) Search(ctx context.Context, c core.Context, q string) ([]core.Row[core.Summary], error) {
	var v []core.Row[core.Summary]
	e := a.call(ctx, "/v1/search", map[string]any{"context": c, "query": q}, &v)
	if e != nil {
		return nil, e
	}
	if e == nil && v == nil {
		return nil, core.ErrInvalidResult
	}
	return v, e
}
func (a *Adapter) Get(ctx context.Context, c core.Context, id string) (*core.Row[core.Ticket], error) {
	var v *core.Row[core.Ticket]
	e := a.call(ctx, "/v1/get", map[string]any{"context": c, "id": id}, &v)
	if e != nil {
		return nil, e
	}
	return v, e
}
func (a *Adapter) Replies(ctx context.Context, c core.Context, id string) (*core.Row[[]core.PublicReply], error) {
	var v *core.Row[[]core.PublicReply]
	e := a.call(ctx, "/v1/replies", map[string]any{"context": c, "id": id}, &v)
	if e != nil {
		return nil, e
	}
	if e == nil && v != nil && v.Data == nil {
		return nil, core.ErrInvalidResult
	}
	return v, e
}
func (a *Adapter) Close() error { return nil }
