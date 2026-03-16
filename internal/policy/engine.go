// Package policy implements the YAML-based policy engine with hot-reload.
package policy

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/template"

	"github.com/fsnotify/fsnotify"
	"github.com/vims/vims/internal/vsphere"
	"gopkg.in/yaml.v3"
)

// --- Types ---

type File struct {
	Rules []Rule `yaml:"rules" json:"rules"`
}

type Rule struct {
	Name        string           `yaml:"name" json:"name"`
	Description string           `yaml:"description" json:"description"`
	Match       MatchCriteria    `yaml:"match" json:"match"`
	Deny        bool             `yaml:"deny,omitempty" json:"deny,omitempty"`
	Attestation AttestationReq   `yaml:"attestation,omitempty" json:"attestation,omitempty"`
	Identity    IdentityGrant    `yaml:"identity,omitempty" json:"identity,omitempty"`
	Credentials CredentialGrants `yaml:"credentials,omitempty" json:"credentials,omitempty"`
	Metadata    MetadataGrant    `yaml:"metadata,omitempty" json:"metadata,omitempty"`
}

type MatchCriteria struct {
	Any              bool              `yaml:"any,omitempty"`
	Name             string            `yaml:"name,omitempty"`
	Folder           string            `yaml:"folder,omitempty"`
	ResourcePool     string            `yaml:"resource_pool,omitempty"`
	Cluster          string            `yaml:"cluster,omitempty"`
	Datacenter       string            `yaml:"datacenter,omitempty"`
	Tags             map[string]string `yaml:"tags,omitempty"`
	CustomAttributes map[string]string `yaml:"custom_attributes,omitempty"`
	GuestOS          string            `yaml:"guest_os,omitempty"`
	PowerState       string            `yaml:"power_state,omitempty"`
}

type AttestationReq struct{ Level int `yaml:"level" json:"level"` }
type IdentityGrant struct{ TokenTTL string `yaml:"token_ttl,omitempty" json:"token_ttl,omitempty"` }

type CredentialGrants struct {
	Vault *VaultGrant `yaml:"vault,omitempty" json:"vault,omitempty"`
	PKI   *PKIGrant   `yaml:"pki,omitempty" json:"pki,omitempty"`
}

type VaultGrant struct {
	Type     string   `yaml:"type" json:"type"`
	Policies []string `yaml:"policies,omitempty" json:"policies,omitempty"`
	Mount    string   `yaml:"mount,omitempty" json:"mount,omitempty"`
	Role     string   `yaml:"role,omitempty" json:"role,omitempty"`
	TTL      string   `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

type PKIGrant struct {
	Role               string   `yaml:"role" json:"role"`
	CommonNameTemplate string   `yaml:"common_name_template" json:"common_name_template"`
	SANTemplate        []string `yaml:"san_template,omitempty" json:"san_template,omitempty"`
	TTL                string   `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

type MetadataGrant struct{ Expose []string `yaml:"expose,omitempty" json:"expose,omitempty"` }

type Result struct {
	Matched  bool   `json:"matched"`
	Denied   bool   `json:"denied"`
	Rule     *Rule  `json:"rule,omitempty"`
	RuleName string `json:"rule_name,omitempty"`
}

type TemplateData struct {
	Name, IP, BIOSUUID, Folder, ResourcePool, Cluster, Datacenter string
	Tags                                                          map[string]string
}

// --- Loader with fsnotify ---

type Loader struct {
	path    string
	logger  *slog.Logger
	mu      sync.RWMutex
	file    *File
	watcher *fsnotify.Watcher
}

func NewLoader(path string, logger *slog.Logger) *Loader {
	return &Loader{path: path, logger: logger.With("component", "policy-loader")}
}

func (l *Loader) Load() error {
	data, err := os.ReadFile(l.path)
	if err != nil {
		return fmt.Errorf("reading policies %s: %w", l.path, err)
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parsing policies: %w", err)
	}
	if len(f.Rules) == 0 {
		return fmt.Errorf("policies must have at least one rule")
	}
	names := map[string]bool{}
	for i, r := range f.Rules {
		if r.Name == "" {
			return fmt.Errorf("rule %d has no name", i)
		}
		if names[r.Name] {
			return fmt.Errorf("duplicate rule name: %s", r.Name)
		}
		names[r.Name] = true
	}
	l.mu.Lock()
	l.file = &f
	l.mu.Unlock()
	l.logger.Info("loaded policies", "rules", len(f.Rules))
	return nil
}

func (l *Loader) Get() *File {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.file
}

// LoadFromBytes parses policies from raw YAML bytes (for dev/embedded use).
func (l *Loader) LoadFromBytes(data []byte) error {
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parsing policies: %w", err)
	}
	if len(f.Rules) == 0 {
		return fmt.Errorf("policies must have at least one rule")
	}
	names := map[string]bool{}
	for i, r := range f.Rules {
		if r.Name == "" {
			return fmt.Errorf("rule %d has no name", i)
		}
		if names[r.Name] {
			return fmt.Errorf("duplicate rule name: %s", r.Name)
		}
		names[r.Name] = true
	}
	l.mu.Lock()
	l.file = &f
	l.mu.Unlock()
	l.logger.Info("loaded policies from bytes", "rules", len(f.Rules))
	return nil
}

// StartWatcher begins watching the policy file for changes via fsnotify.
func (l *Loader) StartWatcher() error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("creating watcher: %w", err)
	}
	if err := w.Add(l.path); err != nil {
		w.Close()
		return fmt.Errorf("watching %s: %w", l.path, err)
	}
	l.watcher = w
	go l.watchLoop()
	l.logger.Info("watching policy file", "path", l.path)
	return nil
}

// StopWatcher stops the file watcher.
func (l *Loader) StopWatcher() {
	if l.watcher != nil {
		l.watcher.Close()
	}
}

func (l *Loader) watchLoop() {
	for {
		select {
		case ev, ok := <-l.watcher.Events:
			if !ok {
				return
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create) != 0 {
				l.logger.Info("policy file changed, reloading")
				if err := l.Load(); err != nil {
					l.logger.Error("reload failed", "error", err)
				}
			}
		case err, ok := <-l.watcher.Errors:
			if !ok {
				return
			}
			l.logger.Error("watcher error", "error", err)
		}
	}
}

// --- Matcher ---

func MatchVM(vm *vsphere.VMIdentity, m MatchCriteria) bool {
	if m.Any {
		return true
	}
	if m.Name != "" && !globMatch(vm.Name, m.Name) {
		return false
	}
	if m.Folder != "" && !folderMatch(vm.Folder, m.Folder) {
		return false
	}
	if m.ResourcePool != "" && !strings.EqualFold(vm.ResourcePool, m.ResourcePool) {
		return false
	}
	if m.Cluster != "" && !strings.EqualFold(vm.Cluster, m.Cluster) {
		return false
	}
	if m.Datacenter != "" && !strings.EqualFold(vm.Datacenter, m.Datacenter) {
		return false
	}
	if m.GuestOS != "" && !globMatch(vm.GuestOS, m.GuestOS) {
		return false
	}
	if m.PowerState != "" && !strings.EqualFold(vm.PowerState, m.PowerState) {
		return false
	}
	for k, v := range m.Tags {
		if vmV, ok := vm.Tags[k]; !ok || !strings.EqualFold(vmV, v) {
			return false
		}
	}
	for k, v := range m.CustomAttributes {
		if vmV, ok := vm.CustomAttributes[k]; !ok || !strings.EqualFold(vmV, v) {
			return false
		}
	}
	return true
}

func globMatch(value, pattern string) bool {
	ok, _ := filepath.Match(strings.ToLower(pattern), strings.ToLower(value))
	return ok
}

func folderMatch(value, pattern string) bool {
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		return strings.HasPrefix(strings.ToLower(value), strings.ToLower(prefix)+"/")
	}
	return globMatch(value, pattern)
}

// --- Engine ---

type Engine struct {
	loader *Loader
	logger *slog.Logger
}

func NewEngine(loader *Loader, logger *slog.Logger) *Engine {
	return &Engine{loader: loader, logger: logger.With("component", "policy-engine")}
}

func (e *Engine) Evaluate(vm *vsphere.VMIdentity) *Result {
	f := e.loader.Get()
	if f == nil {
		return &Result{Matched: false, Denied: true}
	}
	for _, rule := range f.Rules {
		if MatchVM(vm, rule.Match) {
			r := rule
			return &Result{Matched: true, Denied: rule.Deny, Rule: &r, RuleName: rule.Name}
		}
	}
	return &Result{Matched: false, Denied: true}
}

func RenderTemplate(tmpl string, data *TemplateData) (string, error) {
	t, err := template.New("").Parse(tmpl)
	if err != nil {
		return "", fmt.Errorf("parsing template %q: %w", tmpl, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("executing template: %w", err)
	}
	return buf.String(), nil
}

func NewTemplateData(vm *vsphere.VMIdentity, ip string) *TemplateData {
	return &TemplateData{
		Name: vm.Name, IP: ip, BIOSUUID: vm.BIOSUUID,
		Folder: vm.Folder, ResourcePool: vm.ResourcePool,
		Cluster: vm.Cluster, Datacenter: vm.Datacenter, Tags: vm.Tags,
	}
}
