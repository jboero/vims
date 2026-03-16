// Package credentials manages Vault/OpenBao and PKI credential issuance.
//
// Uses net/http to talk to Vault directly — no external vault/api dependency,
// keeping the binary small and the build simple.
package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/vims/vims/internal/config"
	"github.com/vims/vims/internal/policy"
)

// --- Response types ---

// VaultCredential holds Vault-issued credential data.
type VaultCredential struct {
	Token     string            `json:"token,omitempty"`
	SecretID  string            `json:"secret_id,omitempty"`
	Accessor  string            `json:"accessor,omitempty"`
	Policies  []string          `json:"policies,omitempty"`
	LeaseTTL  string            `json:"lease_ttl,omitempty"`
	Renewable bool              `json:"renewable,omitempty"`
	Data      map[string]string `json:"data,omitempty"`
}

// PKICertificate holds certificate data.
type PKICertificate struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	CAChain     string `json:"ca_chain"`
	SerialNum   string `json:"serial_number"`
	ExpiresAt   string `json:"expires_at"`
}

// CredentialResponse combines all backend results.
type CredentialResponse struct {
	Vault *VaultCredential `json:"vault,omitempty"`
	PKI   *PKICertificate  `json:"pki,omitempty"`
}

// --- Vault HTTP client ---

// VaultClient is a minimal Vault/OpenBao HTTP client.
type VaultClient struct {
	addr   string
	token  string
	http   *http.Client
	logger *slog.Logger
}

// NewDisabledVaultClient returns a VaultClient that reports IsConfigured() = false.
func NewDisabledVaultClient() *VaultClient {
	return &VaultClient{}
}

// NewVaultClient creates a Vault client and authenticates.
func NewVaultClient(cfg config.VaultConfig, logger *slog.Logger) (*VaultClient, error) {
	vc := &VaultClient{
		addr:   strings.TrimRight(cfg.Address, "/"),
		logger: logger.With("component", "vault-client"),
		http:   &http.Client{Timeout: 10 * time.Second},
	}

	if cfg.Address == "" {
		logger.Info("vault not configured — credential backend disabled")
		return vc, nil
	}

	// Authenticate
	switch strings.ToLower(cfg.Auth.Method) {
	case "token":
		if cfg.Token != "" {
			vc.token = cfg.Token
		} else if cfg.Auth.TokenFile != "" {
			tok, err := config.ReadFileContent(cfg.Auth.TokenFile)
			if err != nil {
				return nil, fmt.Errorf("reading vault token file: %w", err)
			}
			vc.token = tok
		}
	case "approle":
		roleID, err := config.ReadFileContent(cfg.Auth.RoleIDFile)
		if err != nil {
			return nil, fmt.Errorf("reading role_id: %w", err)
		}
		secretID, err := config.ReadFileContent(cfg.Auth.SecretIDFile)
		if err != nil {
			return nil, fmt.Errorf("reading secret_id: %w", err)
		}
		tok, err := vc.appRoleLogin(roleID, secretID)
		if err != nil {
			return nil, fmt.Errorf("approle login: %w", err)
		}
		vc.token = tok
	case "":
		// No auth method — use direct token if set
		if cfg.Token != "" {
			vc.token = cfg.Token
		}
	default:
		return nil, fmt.Errorf("unsupported vault auth method: %s", cfg.Auth.Method)
	}

	if vc.token != "" {
		logger.Info("vault client authenticated", "addr", cfg.Address)
	}
	return vc, nil
}

// IsConfigured returns true if the vault client has an address and token.
func (vc *VaultClient) IsConfigured() bool {
	return vc != nil && vc.addr != "" && vc.token != ""
}

// appRoleLogin authenticates with Vault via AppRole.
func (vc *VaultClient) appRoleLogin(roleID, secretID string) (string, error) {
	body := map[string]string{"role_id": roleID, "secret_id": secretID}
	resp, err := vc.write("/v1/auth/approle/login", body, "")
	if err != nil {
		return "", err
	}
	auth, ok := resp["auth"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("no auth in approle response")
	}
	tok, _ := auth["client_token"].(string)
	if tok == "" {
		return "", fmt.Errorf("empty token from approle login")
	}
	return tok, nil
}

// --- Credential issuance methods ---

// CreateToken creates a child Vault token with scoped policies.
func (vc *VaultClient) CreateToken(ctx context.Context, grant *policy.VaultGrant, tmpl *policy.TemplateData) (*VaultCredential, error) {
	if !vc.IsConfigured() {
		return nil, fmt.Errorf("vault not configured")
	}

	policies := make([]string, len(grant.Policies))
	for i, p := range grant.Policies {
		rendered, err := policy.RenderTemplate(p, tmpl)
		if err != nil {
			return nil, fmt.Errorf("rendering policy: %w", err)
		}
		policies[i] = rendered
	}

	body := map[string]interface{}{
		"policies": policies,
		"ttl":      grant.TTL,
		"metadata": map[string]string{
			"vm_name": tmpl.Name,
			"vm_ip":   tmpl.IP,
			"source":  "vims",
		},
	}

	resp, err := vc.write("/v1/auth/token/create", body, vc.token)
	if err != nil {
		return nil, fmt.Errorf("creating token: %w", err)
	}

	auth, _ := resp["auth"].(map[string]interface{})
	if auth == nil {
		return nil, fmt.Errorf("no auth in token response")
	}

	tok, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	renewable, _ := auth["renewable"].(bool)
	leaseDur, _ := auth["lease_duration"].(float64)
	var respPolicies []string
	if ps, ok := auth["policies"].([]interface{}); ok {
		for _, p := range ps {
			if s, ok := p.(string); ok {
				respPolicies = append(respPolicies, s)
			}
		}
	}

	return &VaultCredential{
		Token: tok, Accessor: accessor, Policies: respPolicies,
		LeaseTTL: fmt.Sprintf("%ds", int(leaseDur)), Renewable: renewable,
	}, nil
}

// IssueAppRoleSecretID generates a secret_id for a VM's assigned AppRole role.
func (vc *VaultClient) IssueAppRoleSecretID(ctx context.Context, grant *policy.VaultGrant, tmpl *policy.TemplateData) (*VaultCredential, error) {
	if !vc.IsConfigured() {
		return nil, fmt.Errorf("vault not configured")
	}

	roleName, err := policy.RenderTemplate(grant.Role, tmpl)
	if err != nil {
		return nil, fmt.Errorf("rendering role: %w", err)
	}

	path := fmt.Sprintf("/v1/auth/approle/role/%s/secret-id", roleName)
	body := map[string]string{
		"metadata": fmt.Sprintf(`{"vm_name":"%s","source":"vims"}`, tmpl.Name),
	}

	resp, err := vc.write(path, body, vc.token)
	if err != nil {
		return nil, fmt.Errorf("generating secret_id: %w", err)
	}

	data, _ := resp["data"].(map[string]interface{})
	if data == nil {
		return nil, fmt.Errorf("no data in secret_id response")
	}
	secretID, _ := data["secret_id"].(string)
	accessor, _ := data["secret_id_accessor"].(string)

	return &VaultCredential{SecretID: secretID, Accessor: accessor}, nil
}

// ReadDynamicSecret reads a dynamic secret from a mount/role path.
func (vc *VaultClient) ReadDynamicSecret(ctx context.Context, grant *policy.VaultGrant, tmpl *policy.TemplateData) (*VaultCredential, error) {
	if !vc.IsConfigured() {
		return nil, fmt.Errorf("vault not configured")
	}

	mount, err := policy.RenderTemplate(grant.Mount, tmpl)
	if err != nil {
		return nil, fmt.Errorf("rendering mount: %w", err)
	}
	role, err := policy.RenderTemplate(grant.Role, tmpl)
	if err != nil {
		return nil, fmt.Errorf("rendering role: %w", err)
	}

	path := fmt.Sprintf("/v1/%s/creds/%s", mount, role)
	resp, err := vc.read(path)
	if err != nil {
		return nil, fmt.Errorf("reading dynamic secret: %w", err)
	}

	leaseDur, _ := resp["lease_duration"].(float64)
	data := make(map[string]string)
	if d, ok := resp["data"].(map[string]interface{}); ok {
		for k, v := range d {
			data[k] = fmt.Sprintf("%v", v)
		}
	}

	return &VaultCredential{Data: data, LeaseTTL: fmt.Sprintf("%ds", int(leaseDur))}, nil
}

// --- PKI certificate issuance ---

// IssuePKICert issues a certificate via the Vault PKI secrets engine.
func (vc *VaultClient) IssuePKICert(ctx context.Context, pkiMount string, grant *policy.PKIGrant, tmpl *policy.TemplateData) (*PKICertificate, error) {
	if !vc.IsConfigured() {
		return nil, fmt.Errorf("vault not configured")
	}
	if pkiMount == "" {
		return nil, fmt.Errorf("PKI mount not configured")
	}

	cn, err := policy.RenderTemplate(grant.CommonNameTemplate, tmpl)
	if err != nil {
		return nil, fmt.Errorf("rendering CN: %w", err)
	}

	var ipSANs, dnsSANs []string
	for _, sanTmpl := range grant.SANTemplate {
		rendered, err := policy.RenderTemplate(sanTmpl, tmpl)
		if err != nil {
			return nil, fmt.Errorf("rendering SAN: %w", err)
		}
		if isIPish(rendered) {
			ipSANs = append(ipSANs, rendered)
		} else {
			dnsSANs = append(dnsSANs, rendered)
		}
	}

	ttl := grant.TTL
	if ttl == "" {
		ttl = "24h"
	}

	body := map[string]interface{}{
		"common_name": cn,
		"ttl":         ttl,
	}
	if len(dnsSANs) > 0 {
		body["alt_names"] = strings.Join(dnsSANs, ",")
	}
	if len(ipSANs) > 0 {
		body["ip_sans"] = strings.Join(ipSANs, ",")
	}

	path := fmt.Sprintf("/v1/%s/issue/%s", pkiMount, grant.Role)
	resp, err := vc.write(path, body, vc.token)
	if err != nil {
		return nil, fmt.Errorf("issuing cert: %w", err)
	}

	data, _ := resp["data"].(map[string]interface{})
	if data == nil {
		return nil, fmt.Errorf("no data in PKI response")
	}

	cert, _ := data["certificate"].(string)
	privKey, _ := data["private_key"].(string)
	serial, _ := data["serial_number"].(string)
	expiry, _ := data["expiration"].(float64)

	var caChain string
	if chain, ok := data["ca_chain"].([]interface{}); ok {
		for _, c := range chain {
			if s, ok := c.(string); ok {
				caChain += s + "\n"
			}
		}
	}

	return &PKICertificate{
		Certificate: cert, PrivateKey: privKey,
		CAChain: strings.TrimSpace(caChain), SerialNum: serial,
		ExpiresAt: fmt.Sprintf("%.0f", expiry),
	}, nil
}

// --- HTTP helpers ---

func (vc *VaultClient) read(path string) (map[string]interface{}, error) {
	req, err := http.NewRequest("GET", vc.addr+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", vc.token)
	return vc.doJSON(req)
}

func (vc *VaultClient) write(path string, body interface{}, token string) (map[string]interface{}, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", vc.addr+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	return vc.doJSON(req)
}

func (vc *VaultClient) doJSON(req *http.Request) (map[string]interface{}, error) {
	resp, err := vc.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vault request %s %s: %w", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("vault %s %s returned %d: %s", req.Method, req.URL.Path, resp.StatusCode, string(body))
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decoding vault response: %w", err)
	}
	return result, nil
}

func isIPish(s string) bool {
	for _, c := range s {
		if c != '.' && c != ':' && !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return strings.Contains(s, ".") || strings.Contains(s, ":")
}

// --- Manager ---

// Manager coordinates credential issuance across backends.
type Manager struct {
	vault    *VaultClient
	pkiMount string
	logger   *slog.Logger
}

// NewManager creates a credential manager.
func NewManager(vault *VaultClient, pkiMount string, logger *slog.Logger) *Manager {
	return &Manager{vault: vault, pkiMount: pkiMount, logger: logger.With("component", "credentials")}
}

// Issue generates all credentials specified by the matched policy rule.
func (m *Manager) Issue(ctx context.Context, rule *policy.Rule, tmpl *policy.TemplateData) (*CredentialResponse, error) {
	resp := &CredentialResponse{}

	if rule.Credentials.Vault != nil && m.vault.IsConfigured() {
		cred, err := m.issueVault(ctx, rule.Credentials.Vault, tmpl)
		if err != nil {
			m.logger.Warn("vault credential failed", "error", err, "vm", tmpl.Name)
		} else {
			resp.Vault = cred
		}
	}

	if rule.Credentials.PKI != nil && m.vault.IsConfigured() && m.pkiMount != "" {
		cert, err := m.vault.IssuePKICert(ctx, m.pkiMount, rule.Credentials.PKI, tmpl)
		if err != nil {
			m.logger.Warn("PKI cert failed", "error", err, "vm", tmpl.Name)
		} else {
			resp.PKI = cert
		}
	}

	if resp.Vault == nil && resp.PKI == nil {
		return nil, fmt.Errorf("no credentials issued")
	}
	return resp, nil
}

func (m *Manager) issueVault(ctx context.Context, grant *policy.VaultGrant, tmpl *policy.TemplateData) (*VaultCredential, error) {
	switch grant.Type {
	case "token":
		return m.vault.CreateToken(ctx, grant, tmpl)
	case "approle":
		return m.vault.IssueAppRoleSecretID(ctx, grant, tmpl)
	case "dynamic":
		return m.vault.ReadDynamicSecret(ctx, grant, tmpl)
	default:
		return nil, fmt.Errorf("unknown vault credential type: %s", grant.Type)
	}
}
