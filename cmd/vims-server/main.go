// vims-server is the VIMS (vSphere Identity Metadata Service) daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/vims/vims/internal/attestation"
	"github.com/vims/vims/internal/audit"
	"github.com/vims/vims/internal/config"
	"github.com/vims/vims/internal/credentials"
	"github.com/vims/vims/internal/identity"
	"github.com/vims/vims/internal/policy"
	"github.com/vims/vims/internal/server"
	"github.com/vims/vims/internal/vsphere"
)

func main() {
	cfgPath := flag.String("config", "configs/vims.yaml", "path to vims.yaml")
	devMode := flag.Bool("dev", false, "dev mode with stub vSphere on 127.0.0.1:8169")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(logger)

	if err := run(*cfgPath, *devMode, logger); err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run(cfgPath string, devMode bool, logger *slog.Logger) error {
	var cfg *config.Config
	if devMode {
		cfg = devConfig()
		logger.Info("running in dev mode with stub inventory")
	} else {
		var err error
		cfg, err = config.Load(cfgPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// --- vSphere ---
	var fetcher vsphere.Fetcher
	if devMode {
		fetcher = devStubFetcher()
	} else {
		govmomiClient, err := vsphere.NewGovmomiClient(ctx, cfg.VSphere, logger)
		if err != nil {
			return fmt.Errorf("connecting to vCenter: %w", err)
		}
		defer govmomiClient.Close(ctx)
		fetcher = govmomiClient
	}

	cache := vsphere.NewCache(fetcher, cfg.VSphere.Cache, logger)
	if err := cache.Start(ctx); err != nil {
		return fmt.Errorf("starting cache: %w", err)
	}
	resolver := vsphere.NewResolver(cache, logger)

	// --- Attestation ---
	attestEngine, err := attestation.NewEngine(cfg.Attestation, resolver, logger)
	if err != nil {
		return fmt.Errorf("attestation engine: %w", err)
	}

	// --- Policy ---
	policyLoader := policy.NewLoader(cfg.Policies.Path, logger)
	if devMode {
		if err := policyLoader.LoadFromBytes([]byte(devPoliciesYAML)); err != nil {
			return fmt.Errorf("loading dev policies: %w", err)
		}
	} else {
		if err := policyLoader.Load(); err != nil {
			return fmt.Errorf("loading policies: %w", err)
		}
	}
	// fsnotify hot-reload
	if cfg.Policies.Watch {
		if err := policyLoader.StartWatcher(); err != nil {
			logger.Warn("policy file watcher failed to start", "error", err)
		} else {
			defer policyLoader.StopWatcher()
		}
	}
	policyEngine := policy.NewEngine(policyLoader, logger)

	// --- Identity tokens ---
	tokenIssuer, err := identity.NewTokenIssuer(cfg.Identity.Token, logger)
	if err != nil {
		return fmt.Errorf("token issuer: %w", err)
	}

	// --- Credentials (Vault + PKI) ---
	vaultClient, err := credentials.NewVaultClient(cfg.Credentials.Vault, logger)
	if err != nil {
		// Non-fatal: log and continue without vault
		logger.Warn("vault client init failed — credentials disabled", "error", err)
		vaultClient = credentials.NewDisabledVaultClient()
	}
	credManager := credentials.NewManager(vaultClient, cfg.Credentials.PKI.VaultPKIMount, logger)

	// --- Identity service ---
	identitySvc := identity.NewService(resolver, attestEngine, policyEngine, credManager, tokenIssuer, logger)

	// --- Audit ---
	auditLogger, err := audit.NewLogger(cfg.Audit.Path, logger)
	if err != nil {
		return fmt.Errorf("audit logger: %w", err)
	}
	defer auditLogger.Close()

	// --- HTTP Server ---
	listenAddr := cfg.Server.Listen
	if devMode {
		listenAddr = "127.0.0.1:8169"
	}
	srvCfg := cfg.Server
	srvCfg.Listen = listenAddr

	srv := server.New(srvCfg, identitySvc, attestEngine, policyLoader, cache, fetcher, tokenIssuer, auditLogger, logger)
	logger.Info("VIMS starting", "listen", listenAddr, "dev_mode", devMode,
		"vault", vaultClient.IsConfigured(), "vtpm", cfg.Attestation.VTPM.Enabled)
	return srv.ListenAndServe(ctx)
}

// --- Dev mode helpers ---

func devConfig() *config.Config {
	cfg := &config.Config{
		Server: config.ServerConfig{
			Listen:    "127.0.0.1:8169",
			RateLimit: config.RateLimitConfig{RequestsPerSecond: 100, Burst: 200},
		},
		VSphere: config.VSphereConfig{
			VCenter: "vcenter.stub",
			Scope:   config.ScopeConfig{Datacenters: []string{"DC1"}},
		},
		Attestation: config.AttestationConfig{
			VTPM: config.VTPMConfig{Enabled: true}, // Enable vTPM in dev for testing
		},
		Identity: config.IdentityConfig{
			Token: config.TokenConfig{Issuer: "vims-dev"},
		},
		Policies: config.PoliciesConfig{Path: "configs/policies.yaml"},
	}
	config.ApplyDefaults(cfg)
	return cfg
}

func devStubFetcher() *vsphere.StubFetcher {
	stub := vsphere.NewStubFetcher()
	stub.Register(&vsphere.VMIdentity{
		MoRef: "vm-101", Name: "web-01",
		BIOSUUID: "4219dc44-3736-11ee-be56-0242ac120002",
		InstanceUUID: "502e71fa-1234-5678-abcd-0242ac120002",
		GuestOS: "ubuntu64Guest", PowerState: "poweredOn",
		Folder: "/Production/Web/frontend", ResourcePool: "prod-pool",
		Cluster: "prod-cluster", Datacenter: "DC1", Host: "esxi-01.lab",
		Tags:             map[string]string{"env": "production", "role": "web"},
		CustomAttributes: map[string]string{"owner": "platform-team"},
		IPAddresses:      []string{"127.0.0.1", "10.0.1.10"},
		HasVTPM:          true,
	})
	stub.Register(&vsphere.VMIdentity{
		MoRef: "vm-102", Name: "db-01",
		BIOSUUID: "5530ab55-4847-22ff-cf67-1353bd231113",
		GuestOS: "rhel9_64Guest", PowerState: "poweredOn",
		Folder: "/Production/Database/postgres", ResourcePool: "prod-pool",
		Cluster: "prod-cluster", Datacenter: "DC1",
		Tags:        map[string]string{"env": "production", "role": "database"},
		IPAddresses: []string{"10.0.2.20"},
		HasVTPM:     true,
	})
	stub.Register(&vsphere.VMIdentity{
		MoRef: "vm-201", Name: "dev-app-01",
		BIOSUUID: "6641bc66-5958-33aa-da78-2464ce342224",
		GuestOS: "ubuntu64Guest", PowerState: "poweredOn",
		Folder: "/Development/Apps/sandbox", ResourcePool: "dev-pool",
		Cluster: "dev-cluster", Datacenter: "DC1",
		Tags:        map[string]string{"env": "development", "role": "app"},
		IPAddresses: []string{"10.0.10.50"},
	})
	return stub
}

// devPoliciesYAML is the embedded policy for --dev mode so there's no
// dependency on a file existing at a particular path.
const devPoliciesYAML = `
rules:
  - name: "prod-web"
    description: "Production web servers"
    match:
      folder: "/Production/Web/*"
      tags:
        env: "production"
        role: "web"
    attestation:
      level: 0
    identity:
      token_ttl: "1h"
    credentials:
      vault:
        type: "token"
        policies: ["web-secrets-read", "shared-config-read"]
        ttl: "1h"
      pki:
        role: "web-server"
        common_name_template: "{{.Name}}.web.prod.internal"
        san_template:
          - "{{.Name}}.web.prod.internal"
          - "{{.IP}}"
        ttl: "24h"
    metadata:
      expose:
        - "name"
        - "folder"
        - "tags"
        - "cluster"
        - "custom_attributes"

  - name: "prod-db"
    description: "Production database servers — highest security"
    match:
      folder: "/Production/Database/*"
      tags:
        env: "production"
        role: "database"
    attestation:
      level: 1
    identity:
      token_ttl: "30m"
    metadata:
      expose: ["name", "folder", "tags"]

  - name: "dev-all"
    description: "All development VMs — relaxed"
    match:
      tags:
        env: "development"
    attestation:
      level: 0
    identity:
      token_ttl: "4h"
    metadata:
      expose: ["*"]

  - name: "default-deny"
    description: "No matching policy — deny all"
    match:
      any: true
    deny: true
`
