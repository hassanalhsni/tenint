package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"html/template"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Event struct {
	V         int     `json:"v"`
	Time      string  `json:"time"`
	EventID   string  `json:"eventId"`
	TraceID   string  `json:"traceId"`
	Tenant    *string `json:"tenant"`
	Actor     *string `json:"actor"`
	Operation string  `json:"operation"`
	Tool      *string `json:"tool"`
	Decision  string  `json:"decision"`
	Reason    string  `json:"reason"`
	Policy    string  `json:"policy"`
	Rows      int     `json:"rows"`
	LatencyMs float64 `json:"latencyMs"`
}
type Sink struct {
	key       []byte
	directory string
	mu        sync.Mutex
	stdout    io.Writer
	now       func() time.Time
}

var policyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

func New(key64, directory string) (*Sink, error) {
	key, e := base64.StdEncoding.Strict().DecodeString(key64)
	if e != nil || len(key) != 32 {
		return nil, errors.New("invalid audit key")
	}
	return &Sink{key: key, directory: directory, stdout: os.Stdout, now: time.Now}, nil
}
func (s *Sink) Check() error {
	if s.directory == "" {
		return nil
	}
	if e := os.MkdirAll(s.directory, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(s.directory, ".tenint-check-")
	if e != nil {
		return e
	}
	path := f.Name()
	defer os.Remove(path)
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}
func UUID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func (s *Sink) hash(domain string, parts ...string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	for _, p := range parts {
		fmt.Fprintf(m, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(m.Sum(nil))
}
func (s *Sink) Write(e Event, p *core.Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	e.V = 1
	e.Time = now.Format(time.RFC3339Nano)
	e.EventID = UUID()
	if p != nil {
		tenant := s.hash("tenant", p.Issuer, p.Tenant)
		actor := s.hash("actor", p.Issuer, p.Tenant, p.Subject)
		e.Tenant = &tenant
		e.Actor = &actor
	}
	if err := Validate(e); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if s.directory != "" {
		if err = os.MkdirAll(s.directory, 0700); err != nil {
			return err
		}
		file := filepath.Join(s.directory, "tenint-"+now.Format("2006-01-02")+".ndjson")
		f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = f.Write(b); err != nil {
			f.Close()
			return err
		}
		if err = f.Sync(); err != nil {
			f.Close()
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
	}
	_, err = s.stdout.Write(b)
	return err
}
func Validate(e Event) error {
	validOp := e.Operation == "tools/list" || e.Operation == "tools/call" || e.Operation == "other"
	validDecision := e.Decision == "allow" || e.Decision == "deny" || e.Decision == "error"
	validReason := map[string]bool{"OK": true, "INVALID_TOKEN": true, "FORBIDDEN": true, "INVALID_INPUT": true, "NOT_FOUND": true, "INVALID_RESULT": true, "UNAVAILABLE": true}[e.Reason]
	if e.V != 1 || !uuidPattern.MatchString(e.EventID) || !uuidPattern.MatchString(e.TraceID) || !validOp || !validDecision || !validReason || e.Rows < 0 || e.Rows > 9007199254740991 || e.LatencyMs < 0 || math.IsNaN(e.LatencyMs) || math.IsInf(e.LatencyMs, 0) || !policyPattern.MatchString(e.Policy) {
		return errors.New("invalid audit event")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Time); err != nil {
		return err
	}
	if e.Tool != nil && !core.KnownTool(*e.Tool) {
		return errors.New("invalid tool")
	}
	return nil
}

type reportRow struct {
	Group string
	Count int
	P50   string
	P95   string
}

func Report(directory, output string) (int, error) {
	files, e := filepath.Glob(filepath.Join(directory, "tenint-????-??-??.ndjson"))
	if e != nil {
		return 0, e
	}
	groups := map[string][]float64{}
	count := 0
	for _, file := range files {
		f, e := os.Open(file)
		if e != nil {
			return 0, e
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), 1<<20)
		for scanner.Scan() {
			var event Event
			if e = config.CheckJSON(scanner.Bytes()); e != nil {
				f.Close()
				return 0, e
			}
			d := json.NewDecoder(strings.NewReader(scanner.Text()))
			d.DisallowUnknownFields()
			if e = d.Decode(&event); e != nil {
				f.Close()
				return 0, e
			}
			if e = Validate(event); e != nil {
				f.Close()
				return 0, e
			}
			tool := "none"
			if event.Tool != nil {
				tool = *event.Tool
			}
			key := event.Decision + " / " + event.Reason + " / " + tool
			groups[key] = append(groups[key], event.LatencyMs)
			count++
		}
		e = scanner.Err()
		f.Close()
		if e != nil {
			return 0, e
		}
	}
	rows := []reportRow{}
	for key, values := range groups {
		sort.Float64s(values)
		p := func(q float64) string {
			i := int(q*float64(len(values))+.999999) - 1
			if i < 0 {
				i = 0
			}
			return fmt.Sprintf("%.1f", values[i])
		}
		rows = append(rows, reportRow{key, len(values), p(.5), p(.95)})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Group < rows[j].Group })
	f, e := os.Create(output)
	if e != nil {
		return 0, e
	}
	defer f.Close()
	t := template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Tenint audit report</title><style>body{font:16px system-ui;max-width:900px;margin:3rem auto;padding:1rem;color:#172033}table{border-collapse:collapse;width:100%}th,td{padding:.65rem;text-align:left;border-bottom:1px solid #ccd3df}th{background:#edf2f7}</style><h1>Tenint audit report</h1><p>{{.Count}} validated events</p><table><thead><tr><th>Decision / reason / tool</th><th>Count</th><th>p50 ms</th><th>p95 ms</th></tr></thead><tbody>{{range .Rows}}<tr><td>{{.Group}}</td><td>{{.Count}}</td><td>{{.P50}}</td><td>{{.P95}}</td></tr>{{end}}</tbody></table></html>`))
	return count, t.Execute(f, struct {
		Count int
		Rows  []reportRow
	}{count, rows})
}
