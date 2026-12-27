package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tenint/tenint/internal/audit"
	"github.com/tenint/tenint/internal/config"
	"github.com/tenint/tenint/internal/core"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

type Server struct {
	Config  *config.Loaded
	Adapter core.Adapter
	Auth    *Authenticator
	Audit   *audit.Sink
	ready   atomic.Bool
	checked atomic.Int64
}

func NewServer(c *config.Loaded, a core.Adapter, s *audit.Sink) *Server {
	return &Server{Config: c, Adapter: a, Auth: NewAuthenticator(c.Config.Auth, c.Config.Resource), Audit: s}
}
func (s *Server) writeAudit(event audit.Event, p *core.Principal) error {
	done := make(chan error, 1)
	go func() { done <- s.Audit.Write(event, p) }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		return errors.New("audit timeout")
	}
}
func (s *Server) Ready() bool {
	return s.ready.Load() && time.Since(time.Unix(0, s.checked.Load())) < 60*time.Second
}
func (s *Server) SetReady(value bool) { s.ready.Store(value); s.checked.Store(time.Now().UnixNano()) }
func (s *Server) Check(ctx context.Context) error {
	if e := s.Auth.CheckDiscovery(ctx); e != nil {
		s.SetReady(false)
		return e
	}
	if e := s.Auth.Check(ctx); e != nil {
		s.SetReady(false)
		return e
	}
	if e := s.Adapter.Check(ctx); e != nil {
		s.SetReady(false)
		return e
	}
	if e := s.Audit.Check(); e != nil {
		s.SetReady(false)
		return e
	}
	s.SetReady(true)
	return nil
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { writeStatus(w, http.StatusOK, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.Ready() {
			writeStatus(w, 200, "ready")
		} else {
			writeStatus(w, 503, "unavailable")
		}
	})
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": s.Config.Config.Resource, "authorization_servers": []string{s.Config.Config.Auth.Issuer}})
	})
	mux.HandleFunc("/mcp", s.handleMCP)
	return mux
}
func writeStatus(w http.ResponseWriter, code int, status string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
}

type rpcMessage struct {
	Method string `json:"method"`
	Params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"params"`
}

type bufferedResponse struct {
	header http.Header
	code   int
	body   bytes.Buffer
	wroteHeader bool
}

func newBufferedResponse() *bufferedResponse {
	return &bufferedResponse{header: make(http.Header), code: http.StatusOK}
}
func (r *bufferedResponse) Header() http.Header { return r.header }
func (r *bufferedResponse) WriteHeader(code int) {
	if !r.wroteHeader {
		r.code = code
		r.wroteHeader = true
	}
}
func (r *bufferedResponse) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.body.Write(p)
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	trace := audit.UUID()
	event := audit.Event{TraceID: trace, Operation: "other", Decision: "deny", Reason: "FORBIDDEN", Policy: s.Config.Policy.Revision}
	var principal *core.Principal
	audited := false
	defer func() {
		if audited {
			return
		}
		event.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
		if err := s.writeAudit(event, principal); err != nil {
			s.SetReady(false)
		}
	}()
	publicURL, _ := url.Parse(s.Config.Config.Resource)
	if r.Host != publicURL.Host || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != publicURL.Scheme+"://"+publicURL.Host {
		event.Reason = "INVALID_INPUT"
		http.Error(w, "invalid request", 400)
		return
	}
	if !s.Ready() {
		event.Decision = "error"
		event.Reason = "UNAVAILABLE"
		http.Error(w, "unavailable", 503)
		return
	}
	body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if e != nil {
		event.Reason = "INVALID_INPUT"
		http.Error(w, "invalid request", 413)
		return
	}
	var msg rpcMessage
	badJSON := config.CheckJSON(body) != nil
	_ = json.Unmarshal(body, &msg)
	if msg.Method == "tools/list" || msg.Method == "tools/call" {
		event.Operation = msg.Method
	}
	if msg.Method == "tools/call" && core.KnownTool(msg.Params.Name) {
		tool := msg.Params.Name
		event.Tool = &tool
	}
	p, reason := s.Auth.Verify(r.Context(), r.Header.Get("Authorization"))
	if reason != "" {
		event.Reason = reason
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+publicURL.Scheme+`://`+publicURL.Host+`/.well-known/oauth-protected-resource", scope="`+s.Config.Config.Auth.RequiredScope+`"`)
		if reason == "FORBIDDEN" {
			http.Error(w, "forbidden", 403)
		} else {
			http.Error(w, "unauthorized", 401)
		}
		return
	}
	principal = &p
	var recorder *bufferedResponse
	e = s.Adapter.WithRequest(r.Context(), p, func(adapter core.Adapter) error {
		membership, err := adapter.Membership(r.Context(), p)
		if err != nil {
			return err
		}
		visibility, ok := core.Authorize(s.Config.Policy, membership, "")
		if !ok {
			event.Reason = "FORBIDDEN"
			return core.ErrNotFound
		}
		if err = adapter.SetVisibility(r.Context(), visibility); err != nil {
			return err
		}
		if badJSON {
			event.Reason = "INVALID_INPUT"
			return core.ErrInvalidInput
		}
		ctx := core.Context{Principal: p, Visibility: visibility}
		invalid := false
		if msg.Method == "tools/call" && event.Tool != nil {
			if _, err = core.ValidateArgs(*event.Tool, msg.Params.Arguments); err != nil {
				event.Reason = "INVALID_INPUT"
				invalid = true
			}
		}
		server := mcp.NewServer(&mcp.Implementation{Name: "tenint", Version: "0.1.0"}, nil)
		for _, name := range core.ToolNames {
			if _, ok = core.Authorize(s.Config.Policy, membership, name); !ok {
				continue
			}
			s.addTool(server, name, adapter, ctx, &event, invalid)
		}
		handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 64 << 10, DisableLocalhostProtection: true})
		recorder = newBufferedResponse()
		request := r.Clone(r.Context())
		request.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(recorder, request)
		if recorder.code >= 400 {
			event.Decision = "deny"
			event.Reason = "INVALID_INPUT"
		} else if msg.Method == "tools/list" || msg.Method == "other" {
			event.Decision = "allow"
			event.Reason = "OK"
		}
		return nil
	})
	if errors.Is(e, core.ErrNotFound) {
		http.Error(w, "forbidden", 403)
		return
	}
	if errors.Is(e, core.ErrInvalidInput) {
		http.Error(w, "invalid request", 400)
		return
	}
	if e != nil {
		s.SetReady(false)
		event.Decision = "error"
		event.Reason = "UNAVAILABLE"
		http.Error(w, "unavailable", 503)
		return
	}
	if recorder == nil {
		event.Decision = "error"
		event.Reason = "UNAVAILABLE"
		http.Error(w, "unavailable", 503)
		return
	}
	event.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
	audited = true
	if e = s.writeAudit(event, principal); e != nil {
		s.SetReady(false)
		http.Error(w, "unavailable", 503)
		return
	}
	for k, values := range recorder.Header() {
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(recorder.code)
	_, _ = w.Write(recorder.body.Bytes())
}
func (s *Server) addTool(server *mcp.Server, name string, adapter core.Adapter, c core.Context, event *audit.Event, invalid bool) {
	fail := func(reason string) (*mcp.CallToolResult, any, error) {
		event.Decision = "error"
		if reason == "NOT_FOUND" || reason == "INVALID_INPUT" {
			event.Decision = "deny"
		}
		event.Reason = reason
		if reason == "UNAVAILABLE" {
			s.SetReady(false)
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: reason}}}, nil, nil
	}
	success := func(value any, count int) (*mcp.CallToolResult, any, error) {
		b, _ := json.Marshal(value)
		event.Decision = "allow"
		event.Reason = "OK"
		event.Rows = count
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil, nil
	}
	switch name {
	case "search_tickets":
		type Input struct {
			Query string `json:"query"`
		}
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: "Search public ticket subjects"}, func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
			if invalid {
				return fail("INVALID_INPUT")
			}
			rows, e := adapter.Search(ctx, c, in.Query)
			if e != nil {
				return fail("UNAVAILABLE")
			}
			out, e := core.ProjectSearch(c, rows)
			if e != nil {
				return fail(core.SafeError(e))
			}
			return success(out, len(out))
		})
	case "get_ticket":
		type Input struct {
			ID string `json:"id"`
		}
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: "Read a public ticket"}, func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
			if invalid {
				return fail("INVALID_INPUT")
			}
			row, e := adapter.Get(ctx, c, in.ID)
			if e != nil {
				return fail("UNAVAILABLE")
			}
			out, e := core.ProjectTicket(c, row, in.ID)
			if e != nil {
				return fail(core.SafeError(e))
			}
			return success(out, 1)
		})
	case "list_replies":
		type Input struct {
			TicketID string `json:"ticket_id"`
		}
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: "Read public replies to a ticket"}, func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
			if invalid {
				return fail("INVALID_INPUT")
			}
			row, e := adapter.Replies(ctx, c, in.TicketID)
			if e != nil {
				return fail("UNAVAILABLE")
			}
			out, e := core.ProjectReplies(c, row, in.TicketID)
			if e != nil {
				return fail(core.SafeError(e))
			}
			return success(out, len(out))
		})
	}
}
