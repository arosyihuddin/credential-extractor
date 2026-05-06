package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-rod/rod"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
)

// KiloExtractor extracts credentials from Kilo using device flow
type KiloExtractor struct {
	*BaseExtractor
	baseURL string
}

// NewKiloExtractor creates a new Kilo extractor
func NewKiloExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *KiloExtractor {
	baseURL := config.Custom["base_url"]
	if baseURL == "" {
		baseURL = "https://api.kilo.ai/api"
	}

	return &KiloExtractor{
		BaseExtractor: NewBaseExtractor("kilo", browserMgr, config, extractorCfg),
		baseURL:       baseURL,
	}
}

// Extract performs the device flow extraction for Kilo
func (e *KiloExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Kilo device flow extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Step 1: Initiate device flow
	e.Log("info", "Initiating device flow...")
	deviceResp, err := e.initiateDeviceFlow(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to initiate device flow: %w", err)
	}

	e.Log("info", "Device code: %s", deviceResp.Code)
	e.Log("info", "Verification URL: %s", deviceResp.VerificationURL)

	// Step 2: Open verification URL in headless browser
	page, err := e.CreatePage(deviceResp.VerificationURL)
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

	// Step 4: Auto-authorize
	e.Log("info", "Authorizing device...")
	if err := browser.AuthorizeDevice(page, "", e.config.Selectors); err != nil {
		e.Log("warn", "Failed to auto-authorize: %v, continuing to poll...", err)
	}

	// Step 5: Poll for token
	e.Log("info", "Polling for tokens...")
	tokenResp, err := e.pollForToken(ctx, deviceResp.Code)
	if err != nil {
		return nil, fmt.Errorf("failed to poll for token: %w", err)
	}

	// Step 6: Create token
	token, err := e.createToken(tokenResp, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully")
	return token, nil
}

func (e *KiloExtractor) initiateDeviceFlow(ctx context.Context) (*DeviceAuthResponse, error) {
	url := e.baseURL + "/device-auth/codes"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("initiate device flow failed: status %d: %s", resp.StatusCode, string(body))
	}

	var result DeviceAuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	return &result, nil
}

func (e *KiloExtractor) performLogin(page *rod.Page, cred *models.Credential) error {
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

func (e *KiloExtractor) pollForToken(ctx context.Context, code string) (*DeviceStatusResponse, error) {
	url := e.baseURL + "/device-auth/codes/" + code
	maxAttempts := 180
	interval := 5 * time.Second

	client := &http.Client{Timeout: 30 * time.Second}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}

		e.Log("debug", "Poll attempt %d/%d", attempt+1, maxAttempts)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}

		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var result DeviceStatusResponse
		if err := json.Unmarshal(body, &result); err != nil {
			continue
		}

		// Check status
		if result.Status == "completed" && result.Token != "" {
			return &result, nil
		}

		if result.Status == "expired" {
			return nil, fmt.Errorf("device code expired")
		}

		if result.Status == "denied" {
			return nil, fmt.Errorf("authorization denied")
		}
	}

	return nil, fmt.Errorf("polling timeout after %d attempts", maxAttempts)
}

func (e *KiloExtractor) createToken(tokenResp *DeviceStatusResponse, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "kilo"
	tokenData["token"] = tokenResp.Token
	tokenData["user_email"] = tokenResp.UserEmail

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "kilo",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}

// DeviceAuthResponse represents the response from initiating device flow
type DeviceAuthResponse struct {
	Code            string `json:"code"`
	VerificationURL string `json:"verificationUrl"`
	ExpiresIn       int    `json:"expiresIn"`
}

// DeviceStatusResponse represents the response when polling for device flow status
type DeviceStatusResponse struct {
	Status    string `json:"status"`
	Token     string `json:"token"`
	UserEmail string `json:"userEmail"`
}
