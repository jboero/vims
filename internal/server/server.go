// Package server provides the VIMS HTTP server, middleware, and routing.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/vims/vims/internal/attestation"
	"github.com/vims/vims/internal/audit"
	"github.com/vims/vims/internal/config"
	"github.com/vims/vims/internal/identity"
	"github.com/vims/vims/internal/policy"
	"github.com/vims/vims/internal/vsphere"
)

type ctxKey string
const (
	keyReqID ctxKey = "req_id"
	keySrcIP ctxKey = "src_ip"
)

func ReqID(ctx context.Context) string { v, _ := ctx.Value(keyReqID).(string); return v }
func SrcIP(ctx context.Context) string { v, _ := ctx.Value(keySrcIP).(string); return v }

// --- Metrics ---

// Metrics tracks Prometheus-style counters (exported as JSON for now).
type Metrics struct {
	RequestsTotal      atomic.Int64
	RequestsByEndpoint sync.Map // path → *atomic.Int64
	IdentitySuccess    atomic.Int64
	IdentityDenied     atomic.Int64
	AttestSuccess      atomic.Int64
	AttestFailed       atomic.Int64
	CredentialIssued   atomic.Int64
	CacheHits          atomic.Int64
	CacheMisses        atomic.Int64
}

func (m *Metrics) Inc(endpoint string) {
	m.RequestsTotal.Add(1)
	v, _ := m.RequestsByEndpoint.LoadOrStore(endpoint, &atomic.Int64{})
	v.(*atomic.Int64).Add(1)
}

func (m *Metrics) Snapshot() map[string]interface{} {
	snap := map[string]interface{}{
		"requests_total":    m.RequestsTotal.Load(),
		"identity_success":  m.IdentitySuccess.Load(),
		"identity_denied":   m.IdentityDenied.Load(),
		"attest_success":    m.AttestSuccess.Load(),
		"attest_failed":     m.AttestFailed.Load(),
		"credential_issued": m.CredentialIssued.Load(),
		"cache_hits":        m.CacheHits.Load(),
		"cache_misses":      m.CacheMisses.Load(),
	}
	endpoints := map[string]int64{}
	m.RequestsByEndpoint.Range(func(k, v interface{}) bool {
		endpoints[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	snap["requests_by_endpoint"] = endpoints
	return snap
}

// --- Server ---

type Server struct {
	cfg       config.ServerConfig
	identity  *identity.Service
	attest    *attestation.Engine
	policyLdr *policy.Loader
	cache     *vsphere.Cache
	fetcher   vsphere.Fetcher
	token     *identity.TokenIssuer
	audit     *audit.Logger
	logger    *slog.Logger
	metrics   *Metrics
}

func New(
	cfg config.ServerConfig,
	identSvc *identity.Service,
	attest *attestation.Engine,
	policyLdr *policy.Loader,
	cache *vsphere.Cache,
	fetcher vsphere.Fetcher,
	token *identity.TokenIssuer,
	auditLog *audit.Logger,
	logger *slog.Logger,
) *Server {
	return &Server{
		cfg: cfg, identity: identSvc, attest: attest,
		policyLdr: policyLdr, cache: cache, fetcher: fetcher,
		token: token, audit: auditLog, logger: logger,
		metrics: &Metrics{},
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	mux := http.NewServeMux()

	// Operational
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)

	// Identity
	mux.HandleFunc("GET /v1/identity", s.handleIdentity)
	mux.HandleFunc("GET /v1/identity/metadata", s.handleMetadata)
	mux.HandleFunc("GET /v1/identity/token", s.handleToken)
	mux.HandleFunc("GET /v1/identity/credentials", s.handleCredentials)
	mux.HandleFunc("GET /v1/identity/credentials/vault", s.handleCredentials)
	mux.HandleFunc("GET /v1/identity/credentials/pki", s.handleCredentials)

	// Attestation
	mux.HandleFunc("POST /v1/attest/bios-uuid", s.handleAttestBIOS)
	mux.HandleFunc("POST /v1/attest/vtpm", s.handleAttestVTPM)

	// Admin
	mux.HandleFunc("GET /admin/v1/policies", s.handleAdminPolicies)
	mux.HandleFunc("POST /admin/v1/policies/reload", s.handleAdminReload)
	mux.HandleFunc("GET /admin/v1/cache/stats", s.handleAdminCache)
	mux.HandleFunc("POST /admin/v1/cache/flush", s.handleAdminFlush)
	mux.HandleFunc("GET /admin/v1/audit/recent", s.handleAdminAudit)

	rl := newRateLimiter(s.cfg.RateLimit.RequestsPerSecond, s.cfg.RateLimit.Burst)
	handler := chain(mux, srcIPMW, reqIDMW, logMW(s.logger), s.metricsMW, rl.middleware)

	srv := &http.Server{
		Addr: s.cfg.Listen, Handler: handler,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("listening", "addr", s.cfg.Listen)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

// --- Handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if !s.fetcher.IsConnected(r.Context()) {
		writeJSON(w, 503, map[string]string{"status": "not ready"})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ready"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.metrics.Snapshot())
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	jwks, err := s.token.JWKS()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	w.Write(jwks)
}

func (s *Server) handleIdentity(w http.ResponseWriter, r *http.Request) {
	// Support ?source_ip= override for trusted callers (e.g. Vault auth plugin).
	// In production this should be restricted to admin network / mTLS clients.
	ip := SrcIP(r.Context())
	if override := r.URL.Query().Get("source_ip"); override != "" {
		ip = override
	}
	s.audit.Log(audit.Event{Type: audit.EvIdentityReq, RequestID: ReqID(r.Context()), SourceIP: ip, Outcome: "pending"})

	resp, err := s.identity.Resolve(r.Context(), ip)
	if err != nil {
		s.metrics.IdentityDenied.Add(1)
		s.audit.Log(audit.Event{Type: audit.EvIdentityDeny, RequestID: ReqID(r.Context()), SourceIP: ip, Outcome: "denied", Reason: err.Error()})
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	s.metrics.IdentitySuccess.Add(1)
	if resp.Credentials != nil {
		s.metrics.CredentialIssued.Add(1)
	}
	s.audit.Log(audit.Event{Type: audit.EvIdentityOK, RequestID: ReqID(r.Context()), SourceIP: ip, VMName: resp.VM.Name, Rule: resp.Policy.RuleName, Level: resp.Attestation.Level, Outcome: "success"})
	writeJSON(w, 200, resp)
}

func (s *Server) handleMetadata(w http.ResponseWriter, r *http.Request) {
	ip := SrcIP(r.Context())
	resp, err := s.identity.Metadata(r.Context(), ip)
	if err != nil {
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	ip := SrcIP(r.Context())
	resp, err := s.identity.Resolve(r.Context(), ip)
	if err != nil {
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, resp.Token)
}

func (s *Server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	ip := SrcIP(r.Context())
	creds, err := s.identity.CredentialsOnly(r.Context(), ip)
	if err != nil {
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	s.metrics.CredentialIssued.Add(1)
	writeJSON(w, 200, creds)
}

func (s *Server) handleAttestBIOS(w http.ResponseWriter, r *http.Request) {
	ip := SrcIP(r.Context())
	var req struct {
		Nonce    string `json:"nonce"`
		Response string `json:"response"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Nonce == "" {
		ch, err := s.attest.CreateBIOSChallenge(r.Context(), ip)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, ch)
		return
	}
	result, err := s.attest.VerifyBIOSResponse(r.Context(), ip, req.Nonce, req.Response)
	if err != nil {
		s.metrics.AttestFailed.Add(1)
		s.audit.Log(audit.Event{Type: audit.EvAttestFail, RequestID: ReqID(r.Context()), SourceIP: ip, Outcome: "denied", Reason: err.Error()})
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	s.metrics.AttestSuccess.Add(1)
	s.audit.Log(audit.Event{Type: audit.EvAttestOK, RequestID: ReqID(r.Context()), SourceIP: ip, Level: int(result.Level), Outcome: "success"})
	writeJSON(w, 200, result)
}

func (s *Server) handleAttestVTPM(w http.ResponseWriter, r *http.Request) {
	ip := SrcIP(r.Context())
	var req attestation.VTPMQuote
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Nonce == "" {
		// No quote body → issue challenge
		ch, err := s.attest.CreateVTPMChallenge(r.Context(), ip)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, ch)
		return
	}
	result, err := s.attest.VerifyVTPMQuote(r.Context(), ip, &req)
	if err != nil {
		s.metrics.AttestFailed.Add(1)
		s.audit.Log(audit.Event{Type: audit.EvAttestFail, RequestID: ReqID(r.Context()), SourceIP: ip, Outcome: "denied", Reason: err.Error()})
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	s.metrics.AttestSuccess.Add(1)
	s.audit.Log(audit.Event{Type: audit.EvAttestOK, RequestID: ReqID(r.Context()), SourceIP: ip, Level: int(result.Level), Outcome: "success"})
	writeJSON(w, 200, result)
}

func (s *Server) handleAdminPolicies(w http.ResponseWriter, _ *http.Request) {
	f := s.policyLdr.Get()
	if f == nil {
		writeJSON(w, 500, map[string]string{"error": "no policies loaded"})
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) handleAdminReload(w http.ResponseWriter, _ *http.Request) {
	if err := s.policyLdr.Load(); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "reloaded"})
}

func (s *Server) handleAdminCache(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]interface{}{
		"hits": s.cache.Hits, "misses": s.cache.Misses,
	})
}

func (s *Server) handleAdminFlush(w http.ResponseWriter, _ *http.Request) {
	s.cache.Flush()
	writeJSON(w, 200, map[string]string{"status": "flushed"})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.audit.Recent(50))
}

// --- Middleware ---

type middleware func(http.Handler) http.Handler

func chain(h http.Handler, mws ...middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- { h = mws[i](h) }
	return h
}

func srcIPMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keySrcIP, ip)))
	})
}

func reqIDMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyReqID, id)))
	})
}

func logMW(logger *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w, code: 200}
			next.ServeHTTP(sw, r)
			logger.Info("http",
				"method", r.Method, "path", r.URL.Path,
				"status", sw.code, "ms", time.Since(start).Milliseconds(),
				"ip", SrcIP(r.Context()), "rid", ReqID(r.Context()))
		})
	}
}

func (s *Server) metricsMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.metrics.Inc(r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

type rateLimiter struct {
	mu    sync.Mutex
	lims  map[string]*rate.Limiter
	rps   float64
	burst int
}

func newRateLimiter(rps float64, burst int) *rateLimiter {
	return &rateLimiter{lims: make(map[string]*rate.Limiter), rps: rps, burst: burst}
}

func (rl *rateLimiter) get(ip string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if l, ok := rl.lims[ip]; ok { return l }
	l := rate.NewLimiter(rate.Limit(rl.rps), rl.burst)
	rl.lims[ip] = l
	return l
}

func (rl *rateLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := SrcIP(r.Context())
		if ip == "" { ip, _, _ = net.SplitHostPort(r.RemoteAddr) }
		if !rl.get(ip).Allow() {
			writeJSON(w, 429, map[string]string{"error": "rate limited"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func FormatAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil { return listen }
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return fmt.Sprintf("0.0.0.0:%s", port)
	}
	return listen
}
