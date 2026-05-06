package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-rod/rod"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// KimiExtractor extracts credentials from Kimi using device flow
type KimiExtractor struct {
	*BaseExtractor
	clientID string
}

// NewKimiExtractor creates a new Kimi extractor
func NewKimiExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *KimiExtractor {
	clientID := config.Custom["client_id"]
	if clientID == "" {
		clientID = "17e5f671-d194-4dfb-9706-5516cb48c098"
	}

	return &KimiExtractor{
		BaseExtractor: NewBaseExtractor("kimi", browserMgr, config, extractorCfg),
		clientID:      clientID,
	}
}

// Extract performs the device flow extraction for Kimi
func (e *KimiExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Kimi device flow extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Step 1: Request device code
	e.Log("info", "Requesting device code...")
	deviceResp, err := oauth.RequestDeviceCode(ctx, &oauth.DeviceCodeRequest{
		ClientID:  e.clientID,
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

	// Step 3: Auto-login
	e.Log("info", "Performing login...")
	if err := e.performLogin(page, cred); err != nil {
		return nil, fmt.Errorf("failed to perform login: %w", err)
	}

	// Step 4: Auto-authorize device (enter user code if needed)
	e.Log("info", "Authorizing device...")
	if err := browser.AuthorizeDevice(page, deviceResp.UserCode, e.config.Selectors); err != nil {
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

func (e *KimiExtractor) performLogin(page *rod.Page, cred *models.Credential) error {
	// Detect login form
	form, err := browser.DetectLoginForm(page, e.config.Selectors)
	if err != nil {
		return fmt.Errorf("failed to detect login form: %w", err)
	}

	// Fill credentials
	if err := browser.FillOAuthCredentials(page, form, cred.Email, cred.Password); err != nil {
		return fmt.Errorf("failed to fill credentials: %w", err)
	}

	// Submit form
	if err := browser.SubmitOAuthForm(page, form); err != nil {
		return fmt.Errorf("failed to submit form: %w", err)
	}

	time.Sleep(5 * time.Second)

	// Check for errors
	if hasError, errorMsg := browser.DetectLoginError(page); hasError {
		return fmt.Errorf("login failed: %s", errorMsg)
	}

	// Handle 2FA/Captcha
	if browser.DetectCaptcha(page) || browser.Detect2FA(page) {
		e.Log("warn", "Manual intervention required...")
		fmt.Println("\n⚠️  MANUAL INTERVENTION REQUIRED")
		fmt.Println("Please complete captcha/2FA verification")
		if err := browser.WaitForManualIntervention(page, 5*time.Minute); err != nil {
			return fmt.Errorf("manual intervention failed: %w", err)
		}
	}

	return nil
}

func (e *KimiExtractor) createToken(tokens map[string]interface{}, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "kimi"

	for k, v := range tokens {
		tokenData[k] = v
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "kimi",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}
