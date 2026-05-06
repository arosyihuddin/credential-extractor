package extractors

import (
	"context"
	"fmt"

	"github.com/go-rod/rod"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// Extractor defines the interface for credential extractors
type Extractor interface {
	// Name returns the provider name
	Name() string

	// Extract performs the extraction process
	Extract(ctx context.Context, cred *models.Credential) (*models.Token, error)

	// Validate validates the credential before extraction
	Validate(cred *models.Credential) error
}

// BaseExtractor provides common functionality for all extractors
type BaseExtractor struct {
	name         string
	browserMgr   *browser.Manager
	config       *models.ProviderConfig
	extractorCfg *models.ExtractorsConfig
}

// NewBaseExtractor creates a new base extractor
func NewBaseExtractor(
	name string,
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *BaseExtractor {
	return &BaseExtractor{
		name:         name,
		browserMgr:   browserMgr,
		config:       config,
		extractorCfg: extractorCfg,
	}
}

// Name returns the provider name
func (e *BaseExtractor) Name() string {
	return e.name
}

// Validate validates the credential
func (e *BaseExtractor) Validate(cred *models.Credential) error {
	if cred == nil {
		return fmt.Errorf("credential is nil")
	}

	if cred.Provider != e.name {
		return fmt.Errorf("provider mismatch: expected %s, got %s", e.name, cred.Provider)
	}

	return cred.Validate()
}

// CreatePage creates a new browser page
func (e *BaseExtractor) CreatePage(url string) (*rod.Page, error) {
	return e.browserMgr.NewPage(url)
}

// GetConfig returns the provider configuration
func (e *BaseExtractor) GetConfig() *models.ProviderConfig {
	return e.config
}

// GetExtractorConfig returns the extractor configuration
func (e *BaseExtractor) GetExtractorConfig() *models.ExtractorsConfig {
	return e.extractorCfg
}

// Log logs a message with the provider name prefix
func (e *BaseExtractor) Log(level, message string, args ...interface{}) {
	logger := utils.GetLogger()
	msg := fmt.Sprintf("[%s] %s", e.name, message)

	switch level {
	case "debug":
		logger.Debugf(msg, args...)
	case "info":
		logger.Infof(msg, args...)
	case "warn":
		logger.Warnf(msg, args...)
	case "error":
		logger.Errorf(msg, args...)
	default:
		logger.Infof(msg, args...)
	}
}
