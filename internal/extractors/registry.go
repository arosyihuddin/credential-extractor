package extractors

import (
	"fmt"
	"sync"

	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
)

// Registry manages all available extractors
type Registry struct {
	extractors map[string]Extractor
	mu         sync.RWMutex
}

// NewRegistry creates a new extractor registry
func NewRegistry() *Registry {
	return &Registry{
		extractors: make(map[string]Extractor),
	}
}

// Register registers an extractor
func (r *Registry) Register(name string, extractor Extractor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.extractors[name] = extractor
}

// Get retrieves an extractor by name
func (r *Registry) Get(name string) (Extractor, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	extractor, ok := r.extractors[name]
	if !ok {
		return nil, fmt.Errorf("extractor not found: %s", name)
	}

	return extractor, nil
}

// List returns all registered extractor names
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make([]string, 0, len(r.extractors))
	for name := range r.extractors {
		names = append(names, name)
	}

	return names
}

// Has checks if an extractor is registered
func (r *Registry) Has(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()

	_, ok := r.extractors[name]
	return ok
}

// InitializeRegistry initializes the registry with all extractors
func InitializeRegistry(
	browserMgr *browser.Manager,
	providersConfig *models.ProvidersConfig,
	extractorCfg *models.ExtractorsConfig,
) (*Registry, error) {
	registry := NewRegistry()

	// Register Cursor extractor
	if cfg, ok := providersConfig.Providers["cursor"]; ok && cfg.Enabled {
		extractor := NewCursorExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("cursor", extractor)
	}

	// Register iFlow extractor
	if cfg, ok := providersConfig.Providers["iflow"]; ok && cfg.Enabled {
		extractor := NewIFlowExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("iflow", extractor)
	}

	// Register Claude extractor
	if cfg, ok := providersConfig.Providers["claude"]; ok && cfg.Enabled {
		extractor := NewClaudeExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("claude", extractor)
	}

	// Register Codex extractor
	if cfg, ok := providersConfig.Providers["codex"]; ok && cfg.Enabled {
		extractor := NewCodexExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("codex", extractor)
	}

	// Register Gemini extractor
	if cfg, ok := providersConfig.Providers["gemini"]; ok && cfg.Enabled {
		extractor := NewGeminiExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("gemini", extractor)
	}

	// Register Antigravity extractor
	if cfg, ok := providersConfig.Providers["antigravity"]; ok && cfg.Enabled {
		extractor := NewAntigravityExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("antigravity", extractor)
	}

	// Register GitLab extractor
	if cfg, ok := providersConfig.Providers["gitlab"]; ok && cfg.Enabled {
		extractor := NewGitLabExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("gitlab", extractor)
	}

	// Register Kiro extractor
	if cfg, ok := providersConfig.Providers["kiro"]; ok && cfg.Enabled {
		extractor := NewKiroExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("kiro", extractor)
	}

	// Register Kimi extractor
	if cfg, ok := providersConfig.Providers["kimi"]; ok && cfg.Enabled {
		extractor := NewKimiExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("kimi", extractor)
	}

	// Register CodeBuddy extractor
	if cfg, ok := providersConfig.Providers["codebuddy"]; ok && cfg.Enabled {
		extractor := NewCodeBuddyExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("codebuddy", extractor)
	}

	// Register GitHub Copilot extractor
	if cfg, ok := providersConfig.Providers["copilot"]; ok && cfg.Enabled {
		extractor := NewCopilotExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("copilot", extractor)
	}

	// Register Kilo extractor
	if cfg, ok := providersConfig.Providers["kilo"]; ok && cfg.Enabled {
		extractor := NewKiloExtractor(browserMgr, &cfg, extractorCfg)
		registry.Register("kilo", extractor)
	}

	return registry, nil
}
