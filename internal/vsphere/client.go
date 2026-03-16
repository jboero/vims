package vsphere

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/vims/vims/internal/config"
)

// GovmomiClient implements Fetcher using the real vCenter SOAP API.
type GovmomiClient struct {
	cfg    config.VSphereConfig
	client *govmomi.Client
	logger *slog.Logger
}

// NewGovmomiClient creates a new vCenter client and establishes a session.
func NewGovmomiClient(ctx context.Context, cfg config.VSphereConfig, logger *slog.Logger) (*GovmomiClient, error) {
	gc := &GovmomiClient{
		cfg:    cfg,
		logger: logger.With("component", "govmomi"),
	}

	password, err := config.ReadFileContent(cfg.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("reading vcenter password: %w", err)
	}

	u, err := url.Parse(fmt.Sprintf("https://%s/sdk", cfg.VCenter))
	if err != nil {
		return nil, fmt.Errorf("parsing vcenter URL: %w", err)
	}
	u.User = url.UserPassword(cfg.Username, password)

	client, err := govmomi.NewClient(ctx, u, cfg.InsecureSkipVerify)
	if err != nil {
		return nil, fmt.Errorf("connecting to vcenter %s: %w", cfg.VCenter, err)
	}

	gc.client = client
	gc.logger.Info("connected to vCenter", "address", cfg.VCenter, "user", cfg.Username)
	return gc, nil
}

// Close logs out of vCenter.
func (gc *GovmomiClient) Close(ctx context.Context) error {
	if gc.client != nil {
		return gc.client.Logout(ctx)
	}
	return nil
}

// IsConnected returns true if the vCenter session is active.
func (gc *GovmomiClient) IsConnected(_ context.Context) bool {
	return gc.client != nil && gc.client.IsVC()
}

// FetchAllVMs retrieves all VMs across configured datacenters using the
// property collector for efficiency (one bulk call per datacenter).
func (gc *GovmomiClient) FetchAllVMs(ctx context.Context) ([]*VMIdentity, error) {
	var all []*VMIdentity

	for _, dcName := range gc.cfg.Scope.Datacenters {
		vms, err := gc.fetchVMsInDatacenter(ctx, dcName)
		if err != nil {
			gc.logger.Warn("failed to fetch VMs from datacenter", "dc", dcName, "error", err)
			continue
		}
		all = append(all, vms...)
	}

	gc.logger.Info("fetched VM inventory", "total", len(all))
	return all, nil
}

// FindVMByIP uses SearchIndex to find a single VM by IP (cache miss fallback).
func (gc *GovmomiClient) FindVMByIP(ctx context.Context, ip string) (*VMIdentity, error) {
	si := object.NewSearchIndex(gc.client.Client)
	ref, err := si.FindByIp(ctx, nil, ip, true) // true = search VMs (not hosts)
	if err != nil {
		return nil, fmt.Errorf("SearchIndex.FindByIp(%s): %w", ip, err)
	}
	if ref == nil {
		return nil, fmt.Errorf("no VM found for IP %s", ip)
	}

	vm := object.NewVirtualMachine(gc.client.Client, ref.Reference())
	return gc.fetchOneVM(ctx, vm, "")
}

// fetchVMsInDatacenter lists and batch-fetches all VM properties in a datacenter.
func (gc *GovmomiClient) fetchVMsInDatacenter(ctx context.Context, dcName string) ([]*VMIdentity, error) {
	finder := find.NewFinder(gc.client.Client, true)

	dc, err := finder.Datacenter(ctx, dcName)
	if err != nil {
		return nil, fmt.Errorf("datacenter %q not found: %w", dcName, err)
	}
	finder.SetDatacenter(dc)

	vms, err := finder.VirtualMachineList(ctx, "*")
	if err != nil {
		return nil, fmt.Errorf("listing VMs in %q: %w", dcName, err)
	}

	if len(vms) == 0 {
		return nil, nil
	}

	// Batch property collection — single round trip for all VMs in the DC.
	refs := make([]types.ManagedObjectReference, len(vms))
	for i, vm := range vms {
		refs[i] = vm.Reference()
	}

	var moVMs []mo.VirtualMachine
	pc := property.DefaultCollector(gc.client.Client)
	err = pc.Retrieve(ctx, refs, vmProperties, &moVMs)
	if err != nil {
		return nil, fmt.Errorf("batch property fetch in %q: %w", dcName, err)
	}

	var results []*VMIdentity
	for i := range moVMs {
		identity, err := gc.buildIdentity(ctx, &moVMs[i], dcName)
		if err != nil {
			gc.logger.Debug("skipping VM", "name", moVMs[i].Name, "error", err)
			continue
		}
		results = append(results, identity)
	}

	gc.logger.Debug("fetched datacenter VMs", "dc", dcName, "count", len(results))
	return results, nil
}

// fetchOneVM fetches full properties for a single VM (used on cache miss).
func (gc *GovmomiClient) fetchOneVM(ctx context.Context, vm *object.VirtualMachine, dcHint string) (*VMIdentity, error) {
	var moVM mo.VirtualMachine
	pc := property.DefaultCollector(gc.client.Client)
	if err := pc.RetrieveOne(ctx, vm.Reference(), vmProperties, &moVM); err != nil {
		return nil, fmt.Errorf("fetching VM properties: %w", err)
	}
	return gc.buildIdentity(ctx, &moVM, dcHint)
}

// vmProperties is the set of vCenter properties VIMS needs.
var vmProperties = []string{
	"name",
	"config.uuid",
	"config.instanceUuid",
	"config.guestId",
	"config.hardware.device",
	"runtime.powerState",
	"runtime.host",
	"guest.net",
	"guest.ipAddress",
	"resourcePool",
	"parent",
	"customValue",
}

// buildIdentity converts a govmomi MO into a VIMS VMIdentity.
func (gc *GovmomiClient) buildIdentity(ctx context.Context, moVM *mo.VirtualMachine, datacenter string) (*VMIdentity, error) {
	identity := &VMIdentity{
		MoRef:            moVM.Reference().Value,
		Name:             moVM.Name,
		PowerState:       string(moVM.Runtime.PowerState),
		Datacenter:       datacenter,
		Tags:             make(map[string]string),
		CustomAttributes: make(map[string]string),
	}

	if moVM.Config != nil {
		identity.BIOSUUID = moVM.Config.Uuid
		identity.InstanceUUID = moVM.Config.InstanceUuid
		identity.GuestOS = moVM.Config.GuestId

		// Detect vTPM device
		for _, dev := range moVM.Config.Hardware.Device {
			if _, ok := dev.(*types.VirtualTPM); ok {
				identity.HasVTPM = true
				break
			}
		}
	}

	// Extract all IP addresses from guest network info
	if moVM.Guest != nil {
		for _, nic := range moVM.Guest.Net {
			identity.IPAddresses = append(identity.IPAddresses, nic.IpAddress...)
		}
		// Also include the primary IP if not already listed
		if moVM.Guest.IpAddress != "" {
			if !sliceContains(identity.IPAddresses, moVM.Guest.IpAddress) {
				identity.IPAddresses = append(identity.IPAddresses, moVM.Guest.IpAddress)
			}
		}
	}

	// Skip VMs with no IPs — they can't be resolved by source IP anyway
	if len(identity.IPAddresses) == 0 {
		return nil, fmt.Errorf("VM %s has no IP addresses (VMware Tools not running?)", moVM.Name)
	}

	// Resolve folder path (walk up parent chain)
	if moVM.Parent != nil {
		identity.Folder = gc.resolveFolderPath(ctx, *moVM.Parent)
	}

	// Resolve resource pool name
	if moVM.ResourcePool != nil {
		rp := object.NewResourcePool(gc.client.Client, *moVM.ResourcePool)
		if name, err := rp.ObjectName(ctx); err == nil {
			identity.ResourcePool = name
		}
	}

	// Resolve host and cluster
	if moVM.Runtime.Host != nil {
		host := object.NewHostSystem(gc.client.Client, *moVM.Runtime.Host)
		if name, err := host.ObjectName(ctx); err == nil {
			identity.Host = name
		}
		identity.Cluster = gc.resolveCluster(ctx, *moVM.Runtime.Host)
	}

	return identity, nil
}

// resolveFolderPath walks up the folder hierarchy to build a full path.
func (gc *GovmomiClient) resolveFolderPath(ctx context.Context, ref types.ManagedObjectReference) string {
	pc := property.DefaultCollector(gc.client.Client)
	var parts []string
	current := ref

	for current.Type == "Folder" {
		var folder mo.Folder
		if err := pc.RetrieveOne(ctx, current, []string{"name", "parent"}, &folder); err != nil {
			break
		}
		if folder.Parent == nil {
			break
		}
		// Skip datacenter-level root folders ("vm", "host", "datastore", "network")
		if folder.Parent.Type == "Datacenter" {
			break
		}
		parts = append([]string{folder.Name}, parts...)
		current = *folder.Parent
	}

	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// resolveCluster finds the cluster name for a host, if any.
func (gc *GovmomiClient) resolveCluster(ctx context.Context, hostRef types.ManagedObjectReference) string {
	pc := property.DefaultCollector(gc.client.Client)

	var host mo.HostSystem
	if err := pc.RetrieveOne(ctx, hostRef, []string{"parent"}, &host); err != nil {
		return ""
	}
	if host.Parent == nil || host.Parent.Type != "ClusterComputeResource" {
		return "" // standalone host, not in a cluster
	}

	var cluster mo.ClusterComputeResource
	if err := pc.RetrieveOne(ctx, *host.Parent, []string{"name"}, &cluster); err != nil {
		return ""
	}
	return cluster.Name
}

func sliceContains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
