// Package attestation implements BIOS UUID and vTPM attestation.
package attestation

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/vims/vims/internal/config"
	"github.com/vims/vims/internal/vsphere"
)

// Level is the trust level achieved by a VM.
type Level int

const (
	LevelIPOnly   Level = 0
	LevelBIOSUUID Level = 1
	LevelVTPM     Level = 2
)

func (l Level) String() string {
	switch l {
	case LevelIPOnly:
		return "ip-only"
	case LevelBIOSUUID:
		return "bios-uuid"
	case LevelVTPM:
		return "vtpm"
	default:
		return "unknown"
	}
}

// Challenge is a pending attestation challenge.
type Challenge struct {
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
	Type      string    `json:"type"` // "bios-uuid" or "vtpm"
	vmIP      string
	vmRef     string
}

// Result records a completed attestation for a source IP.
type Result struct {
	Level     Level     `json:"level"`
	LevelName string    `json:"level_name"`
	VMIP      string    `json:"vm_ip"`
	VMRef     string    `json:"vm_ref"`
	Timestamp time.Time `json:"timestamp"`
	ExpiresAt time.Time `json:"expires_at"`
}

// VTPMQuote is the data submitted by a VM for vTPM attestation.
type VTPMQuote struct {
	Nonce     string         `json:"nonce"`
	Quote     string         `json:"quote"`      // hex-encoded TPM2_Quote
	Signature string         `json:"signature"`   // hex-encoded quote signature
	AKCertPEM string         `json:"ak_cert_pem"` // PEM-encoded AK certificate
	PCRs      map[int]string `json:"pcrs"`        // PCR index → hex digest
}

// Engine manages attestation challenges and results.
type Engine struct {
	cfg      config.AttestationConfig
	resolver vsphere.Resolver
	hmacKey  []byte
	logger   *slog.Logger

	// Trusted AK CA pool for vTPM verification
	akCACertPool *x509.CertPool

	chMu       sync.Mutex
	challenges map[string]*Challenge

	resMu   sync.RWMutex
	results map[string]*Result
}

// NewEngine creates an attestation engine.
func NewEngine(cfg config.AttestationConfig, resolver vsphere.Resolver, logger *slog.Logger) (*Engine, error) {
	e := &Engine{
		cfg:          cfg,
		resolver:     resolver,
		logger:       logger.With("component", "attestation"),
		challenges:   make(map[string]*Challenge),
		results:      make(map[string]*Result),
		akCACertPool: x509.NewCertPool(),
	}

	// Load HMAC key for BIOS UUID challenges
	if cfg.BIOSUUID.HMACKeyFile != "" {
		key, err := config.ReadFileContent(cfg.BIOSUUID.HMACKeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading HMAC key: %w", err)
		}
		e.hmacKey = []byte(key)
	} else {
		e.hmacKey = make([]byte, 32)
		rand.Read(e.hmacKey)
		e.logger.Warn("using ephemeral HMAC key — set attestation.bios_uuid.hmac_key_file for production")
	}

	// Load trusted AK CA certs for vTPM
	for _, caPath := range cfg.VTPM.TrustedAKCAs {
		data, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("loading AK CA cert %s: %w", caPath, err)
		}
		if !e.akCACertPool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("invalid PEM in AK CA cert %s", caPath)
		}
		e.logger.Info("loaded trusted AK CA", "path", caPath)
	}

	if cfg.VTPM.Enabled && len(cfg.VTPM.TrustedAKCAs) == 0 {
		e.logger.Warn("vTPM enabled but no trusted AK CAs configured — will accept any AK cert in dev mode")
	}

	return e, nil
}

// GetLevel returns the current attestation level for a source IP.
func (e *Engine) GetLevel(ip string) Level {
	e.resMu.RLock()
	defer e.resMu.RUnlock()
	r, ok := e.results[ip]
	if !ok || time.Now().After(r.ExpiresAt) {
		return LevelIPOnly
	}
	return r.Level
}

// --- BIOS UUID (Level 1) ---

// CreateBIOSChallenge issues a BIOS UUID challenge.
func (e *Engine) CreateBIOSChallenge(ctx context.Context, vmIP string) (*Challenge, error) {
	vm, err := e.resolver.ResolveIP(ctx, vmIP)
	if err != nil {
		return nil, fmt.Errorf("resolving VM: %w", err)
	}
	if vm.BIOSUUID == "" {
		return nil, fmt.Errorf("VM %s has no BIOS UUID", vm.Name)
	}
	return e.createChallenge(vmIP, vm.MoRef, "bios-uuid", e.cfg.BIOSUUID.ChallengeTTL)
}

// VerifyBIOSResponse verifies HMAC(nonce, bios_uuid) from the VM.
func (e *Engine) VerifyBIOSResponse(ctx context.Context, vmIP, nonce, response string) (*Result, error) {
	ch, err := e.popChallenge(nonce, vmIP, "bios-uuid")
	if err != nil {
		return nil, err
	}

	vm, err := e.resolver.ResolveIP(ctx, vmIP)
	if err != nil {
		return nil, fmt.Errorf("resolving VM: %w", err)
	}

	expected := computeHMAC(e.hmacKey, nonce, vm.BIOSUUID)
	if !constantTimeHexCompare(response, expected) {
		e.logger.Warn("BIOS UUID attestation failed", "vm", vm.Name, "ip", vmIP)
		return nil, fmt.Errorf("BIOS UUID verification failed")
	}

	result := e.recordResult(vmIP, ch.vmRef, LevelBIOSUUID, e.cfg.BIOSUUID.ChallengeTTL*10)
	e.logger.Info("BIOS UUID attestation succeeded", "vm", vm.Name, "level", result.Level)
	return result, nil
}

// --- vTPM (Level 2) ---

// CreateVTPMChallenge issues a vTPM attestation challenge with nonce.
func (e *Engine) CreateVTPMChallenge(ctx context.Context, vmIP string) (*Challenge, error) {
	if !e.cfg.VTPM.Enabled {
		return nil, fmt.Errorf("vTPM attestation is not enabled")
	}
	vm, err := e.resolver.ResolveIP(ctx, vmIP)
	if err != nil {
		return nil, fmt.Errorf("resolving VM: %w", err)
	}
	if !vm.HasVTPM {
		return nil, fmt.Errorf("VM %s does not have a vTPM", vm.Name)
	}
	return e.createChallenge(vmIP, vm.MoRef, "vtpm", e.cfg.VTPM.QuoteTTL)
}

// VerifyVTPMQuote verifies a vTPM attestation quote from the VM.
//
// Verification steps:
//  1. AK certificate chains to a trusted CA (or any cert in dev mode)
//  2. Nonce is present in the quote (replay protection)
//  3. Quote signature is valid against AK public key
//  4. PCR values match golden measurements from config
func (e *Engine) VerifyVTPMQuote(ctx context.Context, vmIP string, quote *VTPMQuote) (*Result, error) {
	ch, err := e.popChallenge(quote.Nonce, vmIP, "vtpm")
	if err != nil {
		return nil, err
	}

	// 1. Parse and verify AK certificate
	akCert, err := e.verifyAKCert(quote.AKCertPEM)
	if err != nil {
		e.logger.Warn("AK cert verification failed", "ip", vmIP, "error", err)
		return nil, fmt.Errorf("AK certificate verification failed: %w", err)
	}

	// 2. Verify quote signature against AK public key
	quoteBytes, err := hex.DecodeString(quote.Quote)
	if err != nil {
		return nil, fmt.Errorf("invalid quote hex encoding")
	}
	sigBytes, err := hex.DecodeString(quote.Signature)
	if err != nil {
		return nil, fmt.Errorf("invalid signature hex encoding")
	}

	if err := verifyQuoteSignature(akCert, quoteBytes, sigBytes); err != nil {
		e.logger.Warn("quote signature verification failed", "ip", vmIP, "error", err)
		return nil, fmt.Errorf("quote signature invalid: %w", err)
	}

	// 3. Verify nonce is embedded in quote (the quote must contain our nonce)
	nonceBytes, _ := hex.DecodeString(quote.Nonce)
	if !containsBytes(quoteBytes, nonceBytes) {
		return nil, fmt.Errorf("nonce not found in quote — possible replay")
	}

	// 4. Verify PCR values against golden measurements
	if err := e.verifyPCRs(quote.PCRs); err != nil {
		e.logger.Warn("PCR verification failed", "ip", vmIP, "error", err)
		return nil, fmt.Errorf("PCR verification failed: %w", err)
	}

	result := e.recordResult(vmIP, ch.vmRef, LevelVTPM, e.cfg.VTPM.QuoteTTL)
	e.logger.Info("vTPM attestation succeeded", "ip", vmIP, "level", result.Level)
	return result, nil
}

// verifyAKCert parses and verifies the AK certificate chain.
func (e *Engine) verifyAKCert(pemData string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("no PEM block in AK certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing AK certificate: %w", err)
	}

	// If we have trusted CAs, verify the chain
	if len(e.cfg.VTPM.TrustedAKCAs) > 0 {
		opts := x509.VerifyOptions{
			Roots:     e.akCACertPool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if _, err := cert.Verify(opts); err != nil {
			return nil, fmt.Errorf("AK cert chain verification: %w", err)
		}
	} else {
		e.logger.Debug("skipping AK CA chain verification (no trusted CAs configured)")
	}

	return cert, nil
}

// verifyQuoteSignature verifies the TPM2_Quote signature using the AK public key.
func verifyQuoteSignature(cert *x509.Certificate, quote, signature []byte) error {
	digest := sha256.Sum256(quote)
	return cert.CheckSignature(x509.SHA256WithRSA, digest[:], signature)
}

// verifyPCRs checks that reported PCR values match the golden measurements.
func (e *Engine) verifyPCRs(pcrs map[int]string) error {
	if len(e.cfg.VTPM.PCRPolicy) == 0 {
		e.logger.Debug("no PCR policy configured — skipping PCR verification")
		return nil
	}

	for pcrKey, expected := range e.cfg.VTPM.PCRPolicy {
		// Parse "pcr0" → 0, "pcr7" → 7
		var idx int
		if _, err := fmt.Sscanf(pcrKey, "pcr%d", &idx); err != nil {
			return fmt.Errorf("invalid PCR key %q in policy", pcrKey)
		}
		actual, ok := pcrs[idx]
		if !ok {
			return fmt.Errorf("PCR%d not present in attestation", idx)
		}
		// Strip "sha256:" prefix from expected if present
		expVal := expected
		if len(expVal) > 7 && expVal[:7] == "sha256:" {
			expVal = expVal[7:]
		}
		if !constantTimeHexCompare(actual, expVal) {
			return fmt.Errorf("PCR%d mismatch", idx)
		}
	}
	return nil
}

// --- Shared helpers ---

func (e *Engine) createChallenge(vmIP, vmRef, typ string, ttl time.Duration) (*Challenge, error) {
	nonce, err := generateNonce(32)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	ch := &Challenge{
		Nonce: nonce, ExpiresAt: now.Add(ttl), Type: typ,
		vmIP: vmIP, vmRef: vmRef,
	}
	e.chMu.Lock()
	e.challenges[nonce] = ch
	e.chMu.Unlock()
	return ch, nil
}

func (e *Engine) popChallenge(nonce, vmIP, expectedType string) (*Challenge, error) {
	e.chMu.Lock()
	ch, ok := e.challenges[nonce]
	delete(e.challenges, nonce)
	e.chMu.Unlock()

	if !ok {
		return nil, fmt.Errorf("unknown or expired nonce")
	}
	if time.Now().After(ch.ExpiresAt) {
		return nil, fmt.Errorf("challenge expired")
	}
	if ch.vmIP != vmIP {
		return nil, fmt.Errorf("challenge IP mismatch")
	}
	if ch.Type != expectedType {
		return nil, fmt.Errorf("challenge type mismatch: expected %s, got %s", expectedType, ch.Type)
	}
	return ch, nil
}

func (e *Engine) recordResult(vmIP, vmRef string, level Level, ttl time.Duration) *Result {
	now := time.Now()
	r := &Result{
		Level: level, LevelName: level.String(),
		VMIP: vmIP, VMRef: vmRef,
		Timestamp: now, ExpiresAt: now.Add(ttl),
	}
	e.resMu.Lock()
	e.results[vmIP] = r
	e.resMu.Unlock()
	return r
}

// CleanupExpired prunes old challenges and results.
func (e *Engine) CleanupExpired() {
	now := time.Now()
	e.chMu.Lock()
	for k, ch := range e.challenges {
		if now.After(ch.ExpiresAt) {
			delete(e.challenges, k)
		}
	}
	e.chMu.Unlock()
	e.resMu.Lock()
	for k, r := range e.results {
		if now.After(r.ExpiresAt) {
			delete(e.results, k)
		}
	}
	e.resMu.Unlock()
}

// HMACKey returns the engine's HMAC key (for test clients).
func (e *Engine) HMACKey() []byte { return e.hmacKey }

func computeHMAC(key []byte, nonce, uuid string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(nonce))
	mac.Write([]byte(uuid))
	return hex.EncodeToString(mac.Sum(nil))
}

func generateNonce(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating nonce: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func constantTimeHexCompare(a, b string) bool {
	aBytes, err1 := hex.DecodeString(a)
	bBytes, err2 := hex.DecodeString(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(aBytes, bBytes) == 1
}

func containsBytes(haystack, needle []byte) bool {
	if len(needle) == 0 {
		return false
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		if subtle.ConstantTimeCompare(haystack[i:i+len(needle)], needle) == 1 {
			return true
		}
	}
	return false
}
