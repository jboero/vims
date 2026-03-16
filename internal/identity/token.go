package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/vims/vims/internal/attestation"
	"github.com/vims/vims/internal/config"
	"github.com/vims/vims/internal/vsphere"
)

// VIMSClaims are custom JWT claims for VIMS identity tokens.
type VIMSClaims struct {
	jwt.RegisteredClaims
	VMName           string            `json:"vm_name"`
	MoRef            string            `json:"vm_moref"`
	BIOSUUID         string            `json:"bios_uuid"`
	Folder           string            `json:"folder"`
	Cluster          string            `json:"cluster"`
	Datacenter       string            `json:"datacenter,omitempty"`
	Tags             map[string]string `json:"tags,omitempty"`
	AttestationLevel int               `json:"attestation_level"`
	SourceIP         string            `json:"source_ip"`
}

// TokenIssuer signs JWT identity tokens and provides JWKS.
type TokenIssuer struct {
	Issuer     string
	DefaultTTL time.Duration
	MaxTTL     time.Duration

	key    crypto.Signer
	method jwt.SigningMethod
	kid    string // Key ID for JWKS
	logger *slog.Logger
}

func NewTokenIssuer(cfg config.TokenConfig, logger *slog.Logger) (*TokenIssuer, error) {
	ti := &TokenIssuer{
		Issuer: cfg.Issuer, DefaultTTL: cfg.DefaultTTL, MaxTTL: cfg.MaxTTL,
		logger: logger.With("component", "token-issuer"),
	}
	if cfg.SigningKeyFile != "" {
		if err := ti.loadKey(cfg.SigningKeyFile); err != nil {
			return nil, err
		}
	} else {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating ephemeral key: %w", err)
		}
		ti.key = key
		ti.method = jwt.SigningMethodES256
		ti.kid = "vims-dev-1"
		ti.logger.Warn("using ephemeral signing key — set identity.token.signing_key_file for production")
	}
	return ti, nil
}

// Issue creates a signed JWT for the given VM.
func (ti *TokenIssuer) Issue(vm *vsphere.VMIdentity, sourceIP string, level attestation.Level, ttl time.Duration) (*TokenResponse, error) {
	if ti.key == nil {
		return nil, fmt.Errorf("no signing key")
	}
	if ttl <= 0 {
		ttl = ti.DefaultTTL
	}
	if ttl > ti.MaxTTL {
		ttl = ti.MaxTTL
	}
	now := time.Now()
	exp := now.Add(ttl)
	claims := VIMSClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: ti.Issuer, Subject: vm.MoRef,
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(exp),
			ID: fmt.Sprintf("%s-%d", vm.MoRef, now.UnixNano()),
		},
		VMName: vm.Name, MoRef: vm.MoRef, BIOSUUID: vm.BIOSUUID,
		Folder: vm.Folder, Cluster: vm.Cluster, Datacenter: vm.Datacenter,
		Tags: vm.Tags, AttestationLevel: int(level), SourceIP: sourceIP,
	}
	token := jwt.NewWithClaims(ti.method, claims)
	if ti.kid != "" {
		token.Header["kid"] = ti.kid
	}
	signed, err := token.SignedString(ti.key)
	if err != nil {
		return nil, fmt.Errorf("signing JWT: %w", err)
	}
	return &TokenResponse{Token: signed, ExpiresAt: exp}, nil
}

// JWKS returns the JSON Web Key Set for verifying identity tokens.
func (ti *TokenIssuer) JWKS() (json.RawMessage, error) {
	if ti.key == nil {
		return nil, fmt.Errorf("no signing key")
	}

	pub := ti.key.Public()
	jwk := map[string]string{
		"use": "sig",
		"kid": ti.kid,
		"alg": ti.method.Alg(),
	}

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		jwk["kty"] = "EC"
		jwk["crv"] = k.Curve.Params().Name
		jwk["x"] = base64url(k.X)
		jwk["y"] = base64url(k.Y)
	case ed25519.PublicKey:
		jwk["kty"] = "OKP"
		jwk["crv"] = "Ed25519"
		jwk["x"] = base64.RawURLEncoding.EncodeToString([]byte(k))
	case *rsa.PublicKey:
		jwk["kty"] = "RSA"
		jwk["n"] = base64url(k.N)
		jwk["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())
	}

	jwks := map[string]interface{}{"keys": []interface{}{jwk}}
	return json.Marshal(jwks)
}

func base64url(n *big.Int) string {
	return base64.RawURLEncoding.EncodeToString(n.Bytes())
}

func (ti *TokenIssuer) loadKey(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading key %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return fmt.Errorf("no PEM block in %s", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		key, err = x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return fmt.Errorf("unsupported key in %s", path)
			}
		}
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		ti.key, ti.method = k, jwt.SigningMethodES256
	case ed25519.PrivateKey:
		ti.key, ti.method = k, jwt.SigningMethodEdDSA
	case *rsa.PrivateKey:
		ti.key, ti.method = k, jwt.SigningMethodRS256
	default:
		return fmt.Errorf("unsupported key type %T", key)
	}
	ti.kid = "vims-1"
	ti.logger.Info("loaded signing key", "alg", ti.method.Alg())
	return nil
}
