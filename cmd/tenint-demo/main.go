package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: tenint-demo replay")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "replay":
		err = replay()
	case "issuer":
		err = serveIssuer()
	case "proxy":
		err = serveProxy()
	default:
		err = errors.New("unknown command")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "demo failed:", err)
		os.Exit(3)
	}
}
func freePort() (string, error) {
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return "", e
	}
	defer listener.Close()
	return fmt.Sprint(listener.Addr().(*net.TCPAddr).Port), nil
}
func writeCerts(dir string) (string, string, string, error) {
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	ca := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Tenint demo CA"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		return "", "", "", e
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	serial, _ = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if e != nil {
		return "", "", "", e
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		return "", "", "", e
	}
	caPath, certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	for path, data := range map[string][]byte{caPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), keyPath: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})} {
		if e = os.WriteFile(path, data, 0600); e != nil {
			return "", "", "", e
		}
	}
	return caPath, certPath, keyPath, nil
}
func command(path string, args []string, env []string) (*exec.Cmd, error) {
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if e := cmd.Start(); e != nil {
		return nil, e
	}
	return cmd, nil
}
func replay() error {
	dir, e := os.MkdirTemp("", "tenint-demo-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	caPath, certPath, keyPath, e := writeCerts(dir)
	if e != nil {
		return e
	}
	issuerPort, e := freePort()
	if e != nil {
		return e
	}
	bridgePort, e := freePort()
	if e != nil {
		return e
	}
	proxyPort, e := freePort()
	if e != nil {
		return e
	}
	issuerURL := "https://localhost:" + issuerPort + "/"
	bridgeURL := "https://localhost:" + bridgePort
	resource := "https://localhost:" + proxyPort + "/mcp"
	signingKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	public, e := jwk.Import(&signingKey.PublicKey)
	if e != nil {
		return e
	}
	_ = public.Set("kid", "demo-key")
	_ = public.Set("alg", jwa.ES256())
	set := jwk.NewSet()
	_ = set.AddKey(public)
	jwks, e := json.Marshal(set)
	if e != nil {
		return e
	}
	jwksPath := filepath.Join(dir, "jwks.json")
	if e = os.WriteFile(jwksPath, jwks, 0600); e != nil {
		return e
	}
	policy := map[string]any{"version": 1, "revision": "demo-1", "roles": map[string]any{"requester": map[string]any{"visibility": "own", "tools": []string{"search_tickets", "get_ticket", "list_replies"}}}}
	config := map[string]any{"version": 1, "resource": resource, "auth": map[string]any{"issuer": issuerURL, "jwks": issuerURL + "keys", "algorithms": []string{"ES256"}, "claims": map[string]string{"subject": "/sub", "tenant": "/org/id", "scopes": "/scp"}, "requiredScope": "tickets:read"}, "policy": "policy.json", "adapter": map[string]string{"type": "bridge", "baseUrl": bridgeURL, "tokenEnv": "TENINT_BRIDGE_TOKEN"}, "audit": map[string]string{"keyEnv": "TENINT_AUDIT_KEY", "directory": "logs"}}
	for name, value := range map[string]any{"policy.json": policy, "tenint.json": config} {
		b, _ := json.Marshal(value)
		if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			return e
		}
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	binaryDir := filepath.Dir(self)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	backendToken := base64.RawURLEncoding.EncodeToString(randomBytes(24))
	auditKey := base64.StdEncoding.EncodeToString(randomBytes(32))
	children := []*exec.Cmd{}
	defer func() {
		for i := len(children) - 1; i >= 0; i-- {
			_ = children[i].Process.Kill()
			_ = children[i].Wait()
		}
	}()
	start := func(path string, args []string, env []string) error {
		child, err := command(path, args, env)
		if err != nil {
			return err
		}
		children = append(children, child)
		return nil
	}
	common := []string{"DEMO_CERT=" + certPath, "DEMO_KEY=" + keyPath}
	if e = start(self, []string{"issuer"}, append(append([]string{}, common...), "DEMO_ISSUER_PORT="+issuerPort, "DEMO_ISSUER_URL="+issuerURL, "DEMO_JWKS_FILE="+jwksPath)); e != nil {
		return e
	}
	if e = start(filepath.Join(binaryDir, "tenint-bridge"+suffix), nil, []string{"TENINT_BRIDGE_TOKEN=" + backendToken, "TENINT_BRIDGE_CERT=" + certPath, "TENINT_BRIDGE_KEY=" + keyPath, "TENINT_BRIDGE_LISTEN=127.0.0.1:" + bridgePort, "TENINT_FIXTURE_ISSUER=" + issuerURL}); e != nil {
		return e
	}
	if e = start(filepath.Join(binaryDir, "tenint"+suffix), []string{"serve", "--config", filepath.Join(dir, "tenint.json")}, []string{"TENINT_BRIDGE_TOKEN=" + backendToken, "TENINT_AUDIT_KEY=" + auditKey, "TENINT_CA_FILE=" + caPath}); e != nil {
		return e
	}
	if e = start(self, []string{"proxy"}, append(append([]string{}, common...), "DEMO_PROXY_PORT="+proxyPort)); e != nil {
		return e
	}
	pool := x509.NewCertPool()
	caBytes, _ := os.ReadFile(caPath)
	pool.AppendCertsFromPEM(caBytes)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	deadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		res, err := client.Get("https://localhost:" + proxyPort + "/readyz")
		if err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		return errors.New("gateway did not become ready")
	}
	tok := jwt.New()
	_ = tok.Set("iss", issuerURL)
	_ = tok.Set("sub", "alice")
	_ = tok.Set("aud", []string{resource})
	_ = tok.Set("exp", time.Now().Add(5*time.Minute))
	_ = tok.Set("org", map[string]any{"id": "acme"})
	_ = tok.Set("scp", "tickets:read")
	key, e := jwk.Import(signingKey)
	if e != nil {
		return e
	}
	_ = key.Set("kid", "demo-key")
	_ = key.Set("alg", jwa.ES256())
	signed, e := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key))
	if e != nil {
		return e
	}
	call := func(id string, credential []byte) (int, string, error) {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"id":%q}}}`, id)
		req, _ := http.NewRequest("POST", resource, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+string(credential))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Method", "tools/call")
		res, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil {
			return 0, "", err
		}
		return res.StatusCode, string(data), nil
	}
	status, allowed, e := call("AC-1", signed)
	if e != nil {
		return e
	}
	if status != 200 {
		return fmt.Errorf("allowed status %d", status)
	}
	status, blocked, e := call("BE-1", signed)
	if e != nil {
		return e
	}
	if status != 200 || !strings.Contains(allowed, "AC-1") || !strings.Contains(blocked, "NOT_FOUND") || strings.Contains(blocked, "BETA_FORBIDDEN_MARKER") {
		return errors.New("replay assertions failed")
	}
	_ = tok.Set("exp", time.Now().Add(-time.Minute))
	expired, e := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key))
	if e != nil {
		return e
	}
	status, _, e = call("AC-1", expired)
	if e != nil || status != 401 {
		return errors.New("expired token was not rejected")
	}
	status, recovered, e := call("AC-1", signed)
	if e != nil || status != 200 || !strings.Contains(recovered, "AC-1") {
		return errors.New("recovery failed")
	}
	fmt.Println("Allowed: AC-1 public ticket")
	fmt.Println("Blocked: BE-1 (NOT_FOUND)")
	fmt.Println("Expired token: 401; fresh token: recovered")
	return nil
}
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}
func serveIssuer() error {
	port, cert, key := os.Getenv("DEMO_ISSUER_PORT"), os.Getenv("DEMO_CERT"), os.Getenv("DEMO_KEY")
	url := os.Getenv("DEMO_ISSUER_URL")
	jwks, e := os.ReadFile(os.Getenv("DEMO_JWKS_FILE"))
	if e != nil {
		return e
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": url, "jwks_uri": url + "keys"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})
	server := &http.Server{Addr: "127.0.0.1:" + port, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return server.ListenAndServeTLS(cert, key)
}
func serveProxy() error {
	port, cert, key := os.Getenv("DEMO_PROXY_PORT"), os.Getenv("DEMO_CERT"), os.Getenv("DEMO_KEY")
	upstream, _ := url.Parse("http://127.0.0.1:8787")
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	server := &http.Server{Addr: "127.0.0.1:" + port, Handler: proxy, ReadHeaderTimeout: 5 * time.Second}
	return server.ListenAndServeTLS(cert, key)
}
