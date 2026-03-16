package vsphere

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/vims/vims/internal/config"
)

// Cache provides a thread-safe IP→VM lookup with TTL and background refresh.
type Cache struct {
	mu     sync.RWMutex
	byIP   map[string]*VMIdentity
	byUUID map[string]*VMIdentity

	fetcher Fetcher
	cfg     config.CacheConfig
	logger  *slog.Logger

	Hits   int64
	Misses int64
}

// NewCache creates a VM inventory cache.
func NewCache(fetcher Fetcher, cfg config.CacheConfig, logger *slog.Logger) *Cache {
	return &Cache{
		byIP:    make(map[string]*VMIdentity),
		byUUID:  make(map[string]*VMIdentity),
		fetcher: fetcher,
		cfg:     cfg,
		logger:  logger.With("component", "vm-cache"),
	}
}

// Start does an initial sync then runs background refresh. Blocks until ctx done.
func (c *Cache) Start(ctx context.Context) error {
	if err := c.Sync(ctx); err != nil {
		return fmt.Errorf("initial sync: %w", err)
	}
	go c.refreshLoop(ctx)
	return nil
}

// Sync fetches all VMs and rebuilds the cache.
func (c *Cache) Sync(ctx context.Context) error {
	vms, err := c.fetcher.FetchAllVMs(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	byIP := make(map[string]*VMIdentity, len(vms)*2)
	byUUID := make(map[string]*VMIdentity, len(vms))
	for _, vm := range vms {
		vm.LastSeen = now
		for _, ip := range vm.IPAddresses {
			byIP[ip] = vm
		}
		if vm.BIOSUUID != "" {
			byUUID[vm.BIOSUUID] = vm
		}
	}
	c.mu.Lock()
	c.byIP = byIP
	c.byUUID = byUUID
	c.mu.Unlock()
	c.logger.Info("cache synced", "vms", len(vms), "ips", len(byIP))
	return nil
}

// LookupByIP returns the VM for a given IP. Falls through to fetcher on miss.
func (c *Cache) LookupByIP(ctx context.Context, ip string) (*VMIdentity, error) {
	c.mu.RLock()
	vm, ok := c.byIP[ip]
	c.mu.RUnlock()
	if ok {
		c.Hits++
		return vm, nil
	}
	c.Misses++
	vm, err := c.fetcher.FindVMByIP(ctx, ip)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	for _, addr := range vm.IPAddresses {
		c.byIP[addr] = vm
	}
	if vm.BIOSUUID != "" {
		c.byUUID[vm.BIOSUUID] = vm
	}
	c.mu.Unlock()
	return vm, nil
}

// LookupByUUID returns the VM for a BIOS UUID from the cache only.
func (c *Cache) LookupByUUID(uuid string) (*VMIdentity, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	vm, ok := c.byUUID[uuid]
	return vm, ok
}

// Flush clears the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.byIP = make(map[string]*VMIdentity)
	c.byUUID = make(map[string]*VMIdentity)
	c.mu.Unlock()
	c.logger.Info("cache flushed")
}

func (c *Cache) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(c.cfg.FullSyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.Sync(ctx); err != nil {
				c.logger.Error("background sync failed", "error", err)
			}
		}
	}
}

// IPResolver implements the Resolver interface using the cache.
type IPResolver struct {
	cache  *Cache
	logger *slog.Logger
}

// NewResolver creates an IP→VM resolver backed by the cache.
func NewResolver(cache *Cache, logger *slog.Logger) *IPResolver {
	return &IPResolver{cache: cache, logger: logger}
}

// ResolveIP looks up a VM by source IP.
func (r *IPResolver) ResolveIP(ctx context.Context, rawIP string) (*VMIdentity, error) {
	ip := normalizeIP(rawIP)
	if ip == "" {
		return nil, fmt.Errorf("invalid IP: %s", rawIP)
	}
	vm, err := r.cache.LookupByIP(ctx, ip)
	if err != nil {
		return nil, fmt.Errorf("no VM for IP %s: %w", ip, err)
	}
	return vm, nil
}

func normalizeIP(raw string) string {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return ""
}
