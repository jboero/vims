package vsphere

import (
	"context"
	"fmt"
	"sync"
)

// StubFetcher is a testing/dev Fetcher that uses a static VM inventory.
// Load VMs via Register() to simulate a vCenter inventory.
type StubFetcher struct {
	mu  sync.RWMutex
	vms []*VMIdentity
}

func NewStubFetcher() *StubFetcher {
	return &StubFetcher{}
}

// Register adds a VM to the stub inventory.
func (s *StubFetcher) Register(vm *VMIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vms = append(s.vms, vm)
}

func (s *StubFetcher) FetchAllVMs(_ context.Context) ([]*VMIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*VMIdentity, len(s.vms))
	copy(out, s.vms)
	return out, nil
}

func (s *StubFetcher) FindVMByIP(_ context.Context, ip string) (*VMIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, vm := range s.vms {
		for _, addr := range vm.IPAddresses {
			if addr == ip {
				return vm, nil
			}
		}
	}
	return nil, fmt.Errorf("no VM with IP %s in stub inventory", ip)
}

func (s *StubFetcher) IsConnected(_ context.Context) bool { return true }
