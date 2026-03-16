// Package config handles VIMS configuration loading and validation.
package config

import (
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server      ServerConfig      `yaml:"server"`
	VSphere     VSphereConfig     `yaml:"vsphere"`
	Attestation AttestationConfig `yaml:"attestation"`
	Identity    IdentityConfig    `yaml:"identity"`
	Credentials CredentialsConfig `yaml:"credentials"`
	Policies    PoliciesConfig    `yaml:"policies"`
	Audit       AuditConfig       `yaml:"audit"`
}

type ServerConfig struct {
	Listen      string          `yaml:"listen"`
	AdminListen string          `yaml:"admin_listen"`
	TLS         *TLSConfig      `yaml:"tls,omitempty"`
	RateLimit   RateLimitConfig `yaml:"rate_limit"`
}

type TLSConfig struct{ Cert, Key string }

type RateLimitConfig struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int     `yaml:"burst"`
}

type VSphereConfig struct {
	VCenter            string      `yaml:"vcenter"`
	Username           string      `yaml:"username"`
	PasswordFile       string      `yaml:"password_file"`
	InsecureSkipVerify bool        `yaml:"insecure_skip_verify"`
	Cache              CacheConfig `yaml:"cache"`
	Scope              ScopeConfig `yaml:"scope"`
}

type CacheConfig struct {
	TTL              time.Duration `yaml:"ttl"`
	RefreshInterval  time.Duration `yaml:"refresh_interval"`
	FullSyncInterval time.Duration `yaml:"full_sync_interval"`
}

type ScopeConfig struct {
	Datacenters []string `yaml:"datacenters"`
	Clusters    []string `yaml:"clusters,omitempty"`
}

type AttestationConfig struct {
	DefaultLevel int            `yaml:"default_level"`
	BIOSUUID     BIOSUUIDConfig `yaml:"bios_uuid"`
	VTPM         VTPMConfig     `yaml:"vtpm"`
}

type BIOSUUIDConfig struct {
	ChallengeTTL time.Duration `yaml:"challenge_ttl"`
	HMACKeyFile  string        `yaml:"hmac_key_file"`
}

type VTPMConfig struct {
	Enabled      bool              `yaml:"enabled"`
	TrustedAKCAs []string          `yaml:"trusted_ak_cas"`
	PCRPolicy    map[string]string `yaml:"pcr_policy"`
	QuoteTTL     time.Duration     `yaml:"quote_ttl"`
}

type IdentityConfig struct {
	Token TokenConfig `yaml:"token"`
}

type TokenConfig struct {
	SigningKeyFile string        `yaml:"signing_key_file"`
	Issuer         string        `yaml:"issuer"`
	DefaultTTL     time.Duration `yaml:"default_ttl"`
	MaxTTL         time.Duration `yaml:"max_ttl"`
}

type CredentialsConfig struct {
	Vault VaultConfig `yaml:"vault"`
	PKI   PKIConfig   `yaml:"pki"`
}

type VaultConfig struct {
	Address string    `yaml:"address"`
	Token   string    `yaml:"token"`
	Auth    VaultAuth `yaml:"auth"`
}

type VaultAuth struct {
	Method       string `yaml:"method"`
	RoleIDFile   string `yaml:"role_id_file"`
	SecretIDFile string `yaml:"secret_id_file"`
	TokenFile    string `yaml:"token_file"`
}

type PKIConfig struct {
	VaultPKIMount string `yaml:"vault_pki_mount"`
	DefaultTTL    string `yaml:"default_ttl"`
	MaxTTL        string `yaml:"max_ttl"`
}

type PoliciesConfig struct {
	Path  string `yaml:"path"`
	Watch bool   `yaml:"watch"`
}

type AuditConfig struct {
	Path   string `yaml:"path"`
	Format string `yaml:"format"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	ApplyDefaults(cfg)
	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func ApplyDefaults(c *Config) {
	d := func(v *string, def string) { if *v == "" { *v = def } }
	dur := func(v *time.Duration, def time.Duration) { if *v == 0 { *v = def } }
	fl := func(v *float64, def float64) { if *v == 0 { *v = def } }
	in := func(v *int, def int) { if *v == 0 { *v = def } }

	d(&c.Server.Listen, "169.254.169.254:80")
	fl(&c.Server.RateLimit.RequestsPerSecond, 10)
	in(&c.Server.RateLimit.Burst, 50)
	dur(&c.VSphere.Cache.TTL, 60*time.Second)
	dur(&c.VSphere.Cache.RefreshInterval, 30*time.Second)
	dur(&c.VSphere.Cache.FullSyncInterval, 5*time.Minute)
	dur(&c.Attestation.BIOSUUID.ChallengeTTL, 30*time.Second)
	dur(&c.Attestation.VTPM.QuoteTTL, 5*time.Minute)
	dur(&c.Identity.Token.DefaultTTL, time.Hour)
	dur(&c.Identity.Token.MaxTTL, 24*time.Hour)
	d(&c.Identity.Token.Issuer, "vims")
	d(&c.Credentials.PKI.DefaultTTL, "24h")
	d(&c.Credentials.PKI.MaxTTL, "720h")
	d(&c.Audit.Format, "json")
}

func validate(c *Config) error {
	var errs []error
	if c.VSphere.VCenter == "" {
		errs = append(errs, errors.New("vsphere.vcenter is required"))
	}
	if len(c.VSphere.Scope.Datacenters) == 0 {
		errs = append(errs, errors.New("vsphere.scope.datacenters required"))
	}
	if c.Policies.Path == "" {
		errs = append(errs, errors.New("policies.path is required"))
	}
	if c.Attestation.DefaultLevel < 0 || c.Attestation.DefaultLevel > 2 {
		errs = append(errs, fmt.Errorf("attestation.default_level must be 0-2"))
	}
	if len(errs) > 0 {
		return fmt.Errorf("config validation: %w", errors.Join(errs...))
	}
	return nil
}

func ReadFileContent(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := string(data)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s, nil
}
