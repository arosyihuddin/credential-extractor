package browser

import (
	"context"
	"fmt"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/go-rod/stealth"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// Manager manages browser instances
type Manager struct {
	browser *rod.Browser
	config  *models.BrowserConfig
	ctx     context.Context
}

// NewManager creates a new browser manager
func NewManager(ctx context.Context, config *models.BrowserConfig) (*Manager, error) {
	if config == nil {
		config = &models.BrowserConfig{
			Headless: true,
			Timeout:  30 * time.Second,
		}
	}

	return &Manager{
		config: config,
		ctx:    ctx,
	}, nil
}

// Start initializes and starts the browser
func (m *Manager) Start() error {
	utils.GetLogger().Info("Starting browser...")

	// Configure launcher
	l := launcher.New().
		Headless(m.config.Headless).
		Set("disable-blink-features", "AutomationControlled")

	if m.config.NoSandbox {
		l = l.NoSandbox(true)
	}

	if m.config.DisableGPU {
		l = l.Set("disable-gpu")
	}

	if m.config.UserDataDir != "" {
		l = l.UserDataDir(m.config.UserDataDir)
	}

	// Launch browser
	url, err := l.Launch()
	if err != nil {
		return fmt.Errorf("failed to launch browser: %w", err)
	}

	// Connect to browser
	m.browser = rod.New().ControlURL(url).Context(m.ctx)
	if err := m.browser.Connect(); err != nil {
		return fmt.Errorf("failed to connect to browser: %w", err)
	}

	utils.GetLogger().Info("Browser started successfully")
	return nil
}

// NewPage creates a new page with stealth mode enabled
func (m *Manager) NewPage(url string) (*rod.Page, error) {
	if m.browser == nil {
		return nil, fmt.Errorf("browser not started")
	}

	utils.GetLogger().Debugf("Creating new page: %s", url)

	// Create page
	page, err := stealth.Page(m.browser)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}

	// Apply additional stealth measures
	if err := m.applyStealth(page); err != nil {
		page.Close()
		return nil, fmt.Errorf("failed to apply stealth: %w", err)
	}

	// Navigate to URL if provided
	if url != "" {
		if err := page.Timeout(m.config.Timeout).Navigate(url); err != nil {
			page.Close()
			return nil, fmt.Errorf("failed to navigate to %s: %w", url, err)
		}

		// Wait for page to be ready
		if err := page.WaitLoad(); err != nil {
			page.Close()
			return nil, fmt.Errorf("failed to wait for page load: %w", err)
		}
	}

	return page, nil
}

// applyStealth applies additional stealth measures to the page
func (m *Manager) applyStealth(page *rod.Page) error {
	// Set realistic viewport
	if err := page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{
		Width:  1920,
		Height: 1080,
		DeviceScaleFactor: 1,
		Mobile: false,
	}); err != nil {
		return err
	}

	// Set user agent
	userAgent := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	if err := page.SetUserAgent(&proto.NetworkSetUserAgentOverride{
		UserAgent: userAgent,
	}); err != nil {
		return err
	}

	// Set extra headers
	_, _ = page.SetExtraHeaders([]string{
		"Accept-Language", "en-US,en;q=0.9",
	})

	return nil
}

// Close closes the browser
func (m *Manager) Close() error {
	if m.browser != nil {
		utils.GetLogger().Info("Closing browser...")
		return m.browser.Close()
	}
	return nil
}

// GetBrowser returns the underlying browser instance
func (m *Manager) GetBrowser() *rod.Browser {
	return m.browser
}

// IsHeadless returns whether the browser is running in headless mode
func (m *Manager) IsHeadless() bool {
	if m.config == nil {
		return true // default
	}
	return m.config.Headless
}
