package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tenint/tenint/internal/core"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type Auth struct {
	Issuer     string   `json:"issuer"`
	JWKS       string   `json:"jwks"`
	Algorithms []string `json:"algorithms"`
	Claims     struct {
		Subject string `json:"subject"`
		Tenant  string `json:"tenant"`
		Scopes  string `json:"scopes"`
	} `json:"claims"`
	RequiredScope string `json:"requiredScope"`
}
type Adapter struct {
	Type     string `json:"type"`
	URLEnv   string `json:"urlEnv,omitempty"`
	BaseURL  string `json:"baseUrl,omitempty"`
	TokenEnv string `json:"tokenEnv,omitempty"`
}
type Audit struct {
	KeyEnv    string `json:"keyEnv"`
	Directory string `json:"directory,omitempty"`
}
type Config struct {
	Version  int     `json:"version"`
	Resource string  `json:"resource"`
	Auth     Auth    `json:"auth"`
	Policy   string  `json:"policy"`
	Adapter  Adapter `json:"adapter"`
	Audit    Audit   `json:"audit"`
}
type Loaded struct {
	Config         Config
	Policy         core.Policy
	BaseDir        string
	BackendSecret  string
	AuditKey       string
	AuditDirectory string
}

var envName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

func httpsURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}
func readStrict(path string, out any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if e = CheckJSON(b); e != nil {
		return e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(out); e != nil {
		return e
	}
	return nil
}
func Load(path string) (*Loaded, error) {
	if path == "" {
		path = "tenint.json"
	}
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	base := filepath.Dir(abs)
	var c Config
	if e = readStrict(abs, &c); e != nil {
		return nil, e
	}
	raw, e := os.ReadFile(abs)
	if e != nil {
		return nil, e
	}
	var shape map[string]json.RawMessage
	if e = json.Unmarshal(raw, &shape); e != nil {
		return nil, e
	}
	var adapterShape map[string]json.RawMessage
	if e = json.Unmarshal(shape["adapter"], &adapterShape); e != nil {
		return nil, e
	}
	var auditShape map[string]json.RawMessage
	if e = json.Unmarshal(shape["audit"], &auditShape); e != nil {
		return nil, e
	}
	if _, present := auditShape["directory"]; present && c.Audit.Directory == "" {
		return nil, errors.New("empty audit directory")
	}
	if c.Version != 1 || !httpsURL(c.Resource) || !httpsURL(c.Auth.Issuer) || !httpsURL(c.Auth.JWKS) || c.Policy == "" || c.Auth.RequiredScope == "" || c.Auth.Claims.Subject == "" || c.Auth.Claims.Tenant == "" || c.Auth.Claims.Scopes == "" {
		return nil, errors.New("invalid configuration")
	}
	allowed := map[string]bool{"RS256": true, "RS384": true, "RS512": true, "ES256": true, "ES384": true, "ES512": true, "PS256": true, "PS384": true, "PS512": true}
	if len(c.Auth.Algorithms) == 0 {
		return nil, errors.New("missing algorithms")
	}
	for _, a := range c.Auth.Algorithms {
		if !allowed[a] {
			return nil, errors.New("unsupported algorithm")
		}
	}
	for _, p := range []string{c.Auth.Claims.Subject, c.Auth.Claims.Tenant, c.Auth.Claims.Scopes} {
		if !strings.HasPrefix(p, "/") {
			return nil, errors.New("invalid claim pointer")
		}
	}
	var secret string
	switch c.Adapter.Type {
	case "postgres":
		if len(adapterShape) != 2 || !envName.MatchString(c.Adapter.URLEnv) || c.Adapter.BaseURL != "" || c.Adapter.TokenEnv != "" {
			return nil, errors.New("invalid adapter")
		}
		secret = os.Getenv(c.Adapter.URLEnv)
	case "bridge":
		if len(adapterShape) != 3 || !httpsURL(c.Adapter.BaseURL) || !envName.MatchString(c.Adapter.TokenEnv) || c.Adapter.URLEnv != "" {
			return nil, errors.New("invalid adapter")
		}
		secret = os.Getenv(c.Adapter.TokenEnv)
	default:
		return nil, errors.New("invalid adapter")
	}
	if secret == "" || !envName.MatchString(c.Audit.KeyEnv) {
		return nil, errors.New("missing secret")
	}
	key := os.Getenv(c.Audit.KeyEnv)
	if key == "" {
		return nil, errors.New("missing audit key")
	}
	var p core.Policy
	if e = readStrict(filepath.Join(base, c.Policy), &p); e != nil {
		return nil, e
	}
	if e = core.ValidatePolicy(p); e != nil {
		return nil, e
	}
	directory := ""
	if c.Audit.Directory != "" {
		directory = filepath.Join(base, c.Audit.Directory)
	}
	return &Loaded{c, p, base, secret, key, directory}, nil
}

// CheckJSON rejects duplicate object keys, including escaped spellings.
func CheckJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		tok, e := dec.Token()
		if e != nil {
			return e
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, e := dec.Token()
				if e != nil {
					return e
				}
				key, ok := keyTok.(string)
				if !ok {
					return errors.New("invalid key")
				}
				if seen[key] {
					return fmt.Errorf("duplicate JSON key")
				}
				seen[key] = true
				if e = walk(); e != nil {
					return e
				}
			}
			_, e = dec.Token()
			return e
		case '[':
			for dec.More() {
				if e = walk(); e != nil {
					return e
				}
			}
			_, e = dec.Token()
			return e
		default:
			return errors.New("invalid JSON")
		}
	}
	if e := walk(); e != nil {
		return e
	}
	if _, e := dec.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
