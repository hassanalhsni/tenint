package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"github.com/tenint/tenint/internal/tlsroots"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Authenticator struct {
	config    config.Auth
	resource  string
	mu        sync.Mutex
	set       jwk.Set
	refreshed time.Time
	client    *http.Client
	initErr   error
}

func NewAuthenticator(c config.Auth, resource string) *Authenticator {
	client, err := tlsroots.Client()
	return &Authenticator{config: c, resource: resource, client: client, initErr: err}
}
func (a *Authenticator) refresh(ctx context.Context) error {
	set, e := jwk.Fetch(ctx, a.config.JWKS, jwk.WithHTTPClient(a.client))
	if e != nil {
		return e
	}
	usable := false
	for i := 0; i < set.Len(); i++ {
		k, _ := set.Key(i)
		alg, ok := k.Algorithm()
		kid, hasID := k.KeyID()
		if !ok || !hasID || kid == "" || k.KeyType().String() == "oct" {
			continue
		}
		for _, allowed := range a.config.Algorithms {
			if alg.String() == allowed {
				usable = true
			}
		}
	}
	if !usable {
		return errors.New("no usable signing keys")
	}
	a.set = set
	a.refreshed = time.Now()
	return nil
}
func (a *Authenticator) Check(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refresh(ctx)
}
func (a *Authenticator) CheckDiscovery(ctx context.Context) error {
	if a.initErr != nil {
		return a.initErr
	}
	u := strings.TrimRight(a.config.Issuer, "/") + "/.well-known/openid-configuration"
	req, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return e
	}
	res, e := a.client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("issuer discovery unavailable")
	}
	var metadata struct {
		Issuer string `json:"issuer"`
		JWKS   string `json:"jwks_uri"`
	}
	if e = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&metadata); e != nil {
		return e
	}
	if metadata.Issuer != a.config.Issuer || metadata.JWKS != a.config.JWKS {
		return errors.New("issuer metadata mismatch")
	}
	return nil
}
func pointer(v any, p string) any {
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[part]
	}
	return v
}
func (a *Authenticator) Verify(ctx context.Context, header string) (core.Principal, string) {
	if !strings.HasPrefix(header, "Bearer ") {
		return core.Principal{}, "INVALID_TOKEN"
	}
	raw := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return core.Principal{}, "INVALID_TOKEN"
	}
	head, e := base64.RawURLEncoding.DecodeString(parts[0])
	if e != nil {
		return core.Principal{}, "INVALID_TOKEN"
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(head, &h) != nil || h.Kid == "" {
		return core.Principal{}, "INVALID_TOKEN"
	}
	allowed := false
	for _, alg := range a.config.Algorithms {
		if h.Alg == alg {
			allowed = true
		}
	}
	if !allowed {
		return core.Principal{}, "INVALID_TOKEN"
	}
	a.mu.Lock()
	if a.set == nil || time.Since(a.refreshed) > 5*time.Minute {
		if a.refresh(ctx) != nil {
			a.mu.Unlock()
			return core.Principal{}, "INVALID_TOKEN"
		}
	}
	set := a.set
	if _, ok := set.LookupKeyID(h.Kid); !ok && time.Since(a.refreshed) > 30*time.Second {
		_ = a.refresh(ctx)
		set = a.set
	}
	a.mu.Unlock()
	key, ok := set.LookupKeyID(h.Kid)
	if !ok {
		return core.Principal{}, "INVALID_TOKEN"
	}
	algorithm, ok := key.Algorithm()
	if !ok || algorithm.String() != h.Alg {
		return core.Principal{}, "INVALID_TOKEN"
	}
	tok, e := jwt.Parse([]byte(raw), jwt.WithKeySet(set), jwt.WithValidate(false))
	if e != nil {
		return core.Principal{}, "INVALID_TOKEN"
	}
	issuer, ok := tok.Issuer()
	if !ok || issuer != a.config.Issuer {
		return core.Principal{}, "INVALID_TOKEN"
	}
	aud, ok := tok.Audience()
	if !ok {
		return core.Principal{}, "INVALID_TOKEN"
	}
	matched := false
	for _, v := range aud {
		if v == a.resource {
			matched = true
		}
	}
	if !matched {
		return core.Principal{}, "INVALID_TOKEN"
	}
	exp, ok := tok.Expiration()
	if !ok || !exp.After(time.Now()) {
		return core.Principal{}, "INVALID_TOKEN"
	}
	if nbf, ok := tok.NotBefore(); ok && time.Now().Before(nbf) {
		return core.Principal{}, "INVALID_TOKEN"
	}
	b, e := json.Marshal(tok)
	if e != nil {
		return core.Principal{}, "INVALID_TOKEN"
	}
	var claims map[string]any
	if json.Unmarshal(b, &claims) != nil {
		return core.Principal{}, "INVALID_TOKEN"
	}
	subject, ok := pointer(claims, a.config.Claims.Subject).(string)
	if !ok || strings.TrimSpace(subject) == "" {
		return core.Principal{}, "INVALID_TOKEN"
	}
	tenant, ok := pointer(claims, a.config.Claims.Tenant).(string)
	if !ok || strings.TrimSpace(tenant) == "" {
		return core.Principal{}, "INVALID_TOKEN"
	}
	scopeValue := pointer(claims, a.config.Claims.Scopes)
	scopes := []string{}
	switch v := scopeValue.(type) {
	case string:
		scopes = strings.Fields(v)
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return core.Principal{}, "INVALID_TOKEN"
			}
			scopes = append(scopes, s)
		}
	default:
		return core.Principal{}, "INVALID_TOKEN"
	}
	for _, scope := range scopes {
		if scope == a.config.RequiredScope {
			return core.Principal{Issuer: issuer, Subject: subject, Tenant: tenant}, ""
		}
	}
	return core.Principal{}, "FORBIDDEN"
}
