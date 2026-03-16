// Package identity orchestrates the full IP → VM → attest → policy → creds flow.
package identity

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/vims/vims/internal/attestation"
	"github.com/vims/vims/internal/credentials"
	"github.com/vims/vims/internal/policy"
	"github.com/vims/vims/internal/vsphere"
)

// --- Response Types ---

type Response struct {
	VM          *VMMetadata                 `json:"vm"`
	Attestation *AttestationStatus          `json:"attestation"`
	Policy      *PolicyStatus               `json:"policy"`
	Token       *TokenResponse              `json:"token,omitempty"`
	Credentials *credentials.CredentialResponse `json:"credentials,omitempty"`
}

type VMMetadata struct {
	Name             string            `json:"name,omitempty"`
	MoRef            string            `json:"moref,omitempty"`
	BIOSUUID         string            `json:"bios_uuid,omitempty"`
	InstanceUUID     string            `json:"instance_uuid,omitempty"`
	GuestOS          string            `json:"guest_os,omitempty"`
	Folder           string            `json:"folder,omitempty"`
	ResourcePool     string            `json:"resource_pool,omitempty"`
	Cluster          string            `json:"cluster,omitempty"`
	Datacenter       string            `json:"datacenter,omitempty"`
	Tags             map[string]string `json:"tags,omitempty"`
	CustomAttributes map[string]string `json:"custom_attributes,omitempty"`
	IPAddresses      []string          `json:"ip_addresses,omitempty"`
}

type AttestationStatus struct {
	Level     int    `json:"level"`
	LevelName string `json:"level_name"`
}

type PolicyStatus struct {
	RuleName    string `json:"rule_name"`
	Description string `json:"description,omitempty"`
}

type TokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func BuildMetadata(vm *vsphere.VMIdentity, expose []string) *VMMetadata {
	all := len(expose) == 0
	set := map[string]bool{}
	for _, e := range expose {
		if e == "*" { all = true; break }
		set[e] = true
	}
	m := &VMMetadata{}
	if all || set["name"]             { m.Name = vm.Name }
	if all || set["moref"]            { m.MoRef = vm.MoRef }
	if all || set["bios_uuid"]        { m.BIOSUUID = vm.BIOSUUID }
	if all || set["instance_uuid"]    { m.InstanceUUID = vm.InstanceUUID }
	if all || set["guest_os"]         { m.GuestOS = vm.GuestOS }
	if all || set["folder"]           { m.Folder = vm.Folder }
	if all || set["resource_pool"]    { m.ResourcePool = vm.ResourcePool }
	if all || set["cluster"]          { m.Cluster = vm.Cluster }
	if all || set["datacenter"]       { m.Datacenter = vm.Datacenter }
	if all || set["tags"]             { m.Tags = vm.Tags }
	if all || set["custom_attributes"]{ m.CustomAttributes = vm.CustomAttributes }
	if all || set["ip_addresses"]     { m.IPAddresses = vm.IPAddresses }
	return m
}

// --- Service ---

type Service struct {
	resolver vsphere.Resolver
	attest   *attestation.Engine
	policy   *policy.Engine
	creds    *credentials.Manager
	token    *TokenIssuer
	logger   *slog.Logger
}

func NewService(
	resolver vsphere.Resolver,
	attest *attestation.Engine,
	pol *policy.Engine,
	creds *credentials.Manager,
	token *TokenIssuer,
	logger *slog.Logger,
) *Service {
	return &Service{
		resolver: resolver, attest: attest, policy: pol,
		creds: creds, token: token,
		logger: logger.With("component", "identity"),
	}
}

// Resolve performs the full identity flow for a source IP.
func (s *Service) Resolve(ctx context.Context, sourceIP string) (*Response, error) {
	vm, err := s.resolver.ResolveIP(ctx, sourceIP)
	if err != nil {
		return nil, fmt.Errorf("resolution failed: %w", err)
	}

	level := s.attest.GetLevel(sourceIP)

	pr := s.policy.Evaluate(vm)
	if !pr.Matched || pr.Denied {
		return nil, fmt.Errorf("denied by policy for VM %s (rule: %s)", vm.Name, pr.RuleName)
	}

	required := attestation.Level(pr.Rule.Attestation.Level)
	if level < required {
		return nil, fmt.Errorf("attestation %s insufficient, need %s (policy %s)",
			level, required, pr.RuleName)
	}

	expose := pr.Rule.Metadata.Expose
	if len(expose) == 0 {
		expose = []string{"name", "folder", "tags"}
	}

	resp := &Response{
		VM: BuildMetadata(vm, expose),
		Attestation: &AttestationStatus{Level: int(level), LevelName: level.String()},
		Policy:      &PolicyStatus{RuleName: pr.RuleName, Description: pr.Rule.Description},
	}

	// JWT token
	ttl := s.token.DefaultTTL
	if pr.Rule.Identity.TokenTTL != "" {
		if d, err := time.ParseDuration(pr.Rule.Identity.TokenTTL); err == nil {
			ttl = d
		}
	}
	if tok, err := s.token.Issue(vm, sourceIP, level, ttl); err != nil {
		s.logger.Warn("token issuance failed", "error", err)
	} else {
		resp.Token = tok
	}

	// Credentials (Vault + PKI)
	if s.creds != nil && (pr.Rule.Credentials.Vault != nil || pr.Rule.Credentials.PKI != nil) {
		tmpl := policy.NewTemplateData(vm, sourceIP)
		if creds, err := s.creds.Issue(ctx, pr.Rule, tmpl); err != nil {
			s.logger.Warn("credential issuance failed", "error", err, "vm", vm.Name)
		} else {
			resp.Credentials = creds
		}
	}

	s.logger.Info("identity resolved",
		"vm", vm.Name, "ip", sourceIP, "level", level, "rule", pr.RuleName)
	return resp, nil
}

// Metadata returns only VM metadata (no token/creds).
func (s *Service) Metadata(ctx context.Context, sourceIP string) (*Response, error) {
	vm, err := s.resolver.ResolveIP(ctx, sourceIP)
	if err != nil {
		return nil, err
	}
	pr := s.policy.Evaluate(vm)
	if !pr.Matched || pr.Denied {
		return nil, fmt.Errorf("denied by policy")
	}
	expose := pr.Rule.Metadata.Expose
	if len(expose) == 0 {
		expose = []string{"name", "folder", "tags"}
	}
	level := s.attest.GetLevel(sourceIP)
	return &Response{
		VM:          BuildMetadata(vm, expose),
		Attestation: &AttestationStatus{Level: int(level), LevelName: level.String()},
		Policy:      &PolicyStatus{RuleName: pr.RuleName, Description: pr.Rule.Description},
	}, nil
}

// CredentialsOnly returns only credentials (requires prior attestation).
func (s *Service) CredentialsOnly(ctx context.Context, sourceIP string) (*credentials.CredentialResponse, error) {
	vm, err := s.resolver.ResolveIP(ctx, sourceIP)
	if err != nil {
		return nil, err
	}
	level := s.attest.GetLevel(sourceIP)
	pr := s.policy.Evaluate(vm)
	if !pr.Matched || pr.Denied {
		return nil, fmt.Errorf("denied by policy")
	}
	required := attestation.Level(pr.Rule.Attestation.Level)
	if level < required {
		return nil, fmt.Errorf("attestation insufficient")
	}
	if s.creds == nil {
		return nil, fmt.Errorf("no credential backends configured")
	}
	tmpl := policy.NewTemplateData(vm, sourceIP)
	return s.creds.Issue(ctx, pr.Rule, tmpl)
}
