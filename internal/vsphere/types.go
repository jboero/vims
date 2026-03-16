// Package vsphere provides VM identity resolution via vCenter.
package vsphere

import (
	"context"
	"time"
)

// VMIdentity represents a resolved VM with vCenter-authoritative attributes.
type VMIdentity struct {
	MoRef            string            `json:"moref"`
	Name             string            `json:"name"`
	BIOSUUID         string            `json:"bios_uuid"`
	InstanceUUID     string            `json:"instance_uuid"`
	GuestOS          string            `json:"guest_os"`
	PowerState       string            `json:"power_state"`
	Folder           string            `json:"folder"`
	ResourcePool     string            `json:"resource_pool"`
	Cluster          string            `json:"cluster"`
	Datacenter       string            `json:"datacenter"`
	Host             string            `json:"host"`
	Tags             map[string]string `json:"tags"`
	CustomAttributes map[string]string `json:"custom_attributes"`
	IPAddresses      []string          `json:"ip_addresses"`
	HasVTPM          bool              `json:"has_vtpm"`
	LastSeen         time.Time         `json:"last_seen"`
}

// Resolver resolves source IPs to VM identities.
type Resolver interface {
	ResolveIP(ctx context.Context, ip string) (*VMIdentity, error)
}

// Fetcher retrieves VM inventory from vCenter (or a stub).
type Fetcher interface {
	FetchAllVMs(ctx context.Context) ([]*VMIdentity, error)
	FindVMByIP(ctx context.Context, ip string) (*VMIdentity, error)
	IsConnected(ctx context.Context) bool
}
