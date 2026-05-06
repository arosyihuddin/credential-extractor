package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// CopilotExtractor extracts credentials from GitHub Copilot using device flow
type CopilotExtractor struct {
	*BaseExtractor
	clientID string
}

// NewCopilotExtractor creates a new GitHub Copilot extractor
func NewCopilotExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *CopilotExtractor {
	clientID := config.Custom["client_id"]
	if clientID == "" {
		clientID = "Iv1.b507a08c87ecfe98"
	}

	return &CopilotExtractor{
		BaseExtractor: NewBaseExtractor("copilot", browserMgr, config, extractorCfg),
		clientID:      clientID,
	}
}

// Extract performs the device flow extraction for GitHub Copilot
func (e *CopilotExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting GitHub Copilot device flow extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Step 1: Request device code
	e.Log("info", "Requesting device code...")
	scope := e.config.Custom["scope"]
	if scope == "" {
		scope = "read:user user:email"
	}

	deviceResp, err := oauth.RequestDeviceCode(ctx, &oauth.DeviceCodeRequest{
		ClientID:  e.clientID,
		Scope:     scope,
		DeviceURL: e.config.Custom["device_code_url"],
	})
	if err != nil {
		return nil, fmt.Errorf("failed to request device code: %w", err)
	}

	e.Log("info", "Device code: %s", deviceResp.UserCode)
	e.Log("info", "Verification URL: %s", deviceResp.VerificationURI)

	// Step 2: Open verification URL in headless browser
	verificationURL := deviceResp.VerificationURI
	if deviceResp.VerificationURIComplete != "" {
		verificationURL = deviceResp.VerificationURIComplete
	}

	page, err := e.CreatePage(verificationURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	time.Sleep(3 * time.Second)

	// Step 3: Auto-login to GitHub
	e.Log("info", "Performing GitHub login...")
	if err := e.performGitHubLogin(page, cred); err != nil {
		return nil, fmt.Errorf("failed to perform GitHub login: %w", err)
	}

	// Step 4: Auto-authorize device
	e.Log("info", "Authorizing device...")
	if err := browser.AuthorizeDevice(page, "", e.config.Selectors); err != nil {
		e.Log("warn", "Failed to auto-authorize: %v, continuing to poll...", err)
	}

	// Step 5: Poll for token
	e.Log("info", "Polling for tokens...")
	tokens, err := oauth.PollForDeviceToken(ctx, &oauth.DeviceTokenPollConfig{
		TokenURL:   e.config.Custom["token_url"],
		DeviceCode: deviceResp.DeviceCode,
		ClientID:   e.clientID,
		GrantType:  "urn:ietf:params:oauth:grant-type:device_code",
		Interval:   5 * time.Second,
		MaxAttempts: 180,
		Headers: map[string]string{
			"Accept": "application/json",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to poll for token: %w", err)
	}

	// Step 6: Create token
	token, err := e.createToken(tokens, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully")
	return token, nil
}

func (e *CopilotExtractor) performGitHubLogin(page *rod.Page, cred *models.Credential) error {
	currentURL := page.MustInfo().URL

	// Check if already logged in
	if !strings.Contains(currentURL, "login") && !strings.Contains(currentURL, "session") {
		e.Log("info", "Already logged in to GitHub")
		return nil
	}

	// Find login field (GitHub uses 'login' not 'email')
	loginSelectors := []string{
		"input[name='login']",
		"input[id='login_field']",
		"input[type='text']",
	}

	var loginField *rod.Element
	for _, selector := range loginSelectors {
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			loginField = elem
			break
		}
	}

	if loginField == nil {
		return fmt.Errorf("login field not found")
	}

	// Fill login (email or username)
	if err := loginField.Focus(); err != nil {
		return fmt.Errorf("failed to focus login field: %w", err)
	}
	if err := loginField.Input(cred.Email); err != nil {
		return fmt.Errorf("failed to input login: %w", err)
	}

	browser.RandomDelay(500*time.Millisecond, 1*time.Second)

	// Find password field
	passwordField, err := page.Timeout(5 * time.Second).Element("input[name='password']")
	if err != nil {
		return fmt.Errorf("password field not found: %w", err)
	}

	if err := passwordField.Focus(); err != nil {
		return fmt.Errorf("failed to focus password field: %w", err)
	}
	if err := passwordField.Input(cred.Password); err != nil {
		return fmt.Errorf("failed to input password: %w", err)
	}

	browser.RandomDelay(500*time.Millisecond, 1*time.Second)

	// Submit form
	submitSelectors := []string{
		"input[type='submit']",
		"button[type='submit']",
		"input[value='Sign in']",
	}

	for _, selector := range submitSelectors {
		elem, err := page.Timeout(2 * time.Second).Element(selector)
		if err == nil && elem != nil {
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err == nil {
				break
			}
		}
	}

	// Fallback: press Enter
	if err := page.Keyboard.Type(input.Enter); err != nil {
		e.Log("warn", "Failed to press Enter: %v", err)
	}

	time.Sleep(5 * time.Second)

	// Check for errors
	if hasError, errorMsg := browser.DetectLoginError(page); hasError {
		return fmt.Errorf("login failed: %s", errorMsg)
	}

	// Handle 2FA
	if browser.Detect2FA(page) {
		e.Log("warn", "2FA detected - waiting for manual intervention...")
		fmt.Println("\n⚠️  2FA REQUIRED")
		fmt.Println("Please complete 2FA verification")
		if err := browser.WaitForManualIntervention(page, 5*time.Minute); err != nil {
			return fmt.Errorf("2FA not completed: %w", err)
		}
	}

	return nil
}

func (e *CopilotExtractor) createToken(tokens map[string]interface{}, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "copilot"

	for k, v := range tokens {
		tokenData[k] = v
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "copilot",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}
