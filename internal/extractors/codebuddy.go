package extractors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-rod/rod"
	"github.com/google/uuid"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
)

// CodeBuddyExtractor extracts credentials from CodeBuddy using custom polling
type CodeBuddyExtractor struct {
	*BaseExtractor
	baseURL string
}

// NewCodeBuddyExtractor creates a new CodeBuddy extractor
func NewCodeBuddyExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *CodeBuddyExtractor {
	baseURL := config.Custom["base_url"]
	if baseURL == "" {
		baseURL = "https://copilot.tencent.com"
	}

	return &CodeBuddyExtractor{
		BaseExtractor: NewBaseExtractor("codebuddy", browserMgr, config, extractorCfg),
		baseURL:       baseURL,
	}
}

// Extract performs the custom polling extraction for CodeBuddy
func (e *CodeBuddyExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting CodeBuddy extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Step 1: Fetch auth state
	e.Log("info", "Fetching auth state...")
	stateResp, err := e.fetchAuthState(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch auth state: %w", err)
	}

	e.Log("info", "Auth URL: %s", stateResp.AuthURL)

	// Step 2: Open auth URL in headless browser
	page, err := e.CreatePage(stateResp.AuthURL)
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
	e.Log("info", "Authorizing...")
	if err := browser.AuthorizeDevice(page, "", e.config.Selectors); err != nil {
		e.Log("warn", "Failed to auto-authorize: %v, continuing to poll...", err)
	}

	// Step 5: Poll for token
	e.Log("info", "Polling for tokens...")
	tokens, err := e.pollForToken(ctx, stateResp.State)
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

func (e *CodeBuddyExtractor) fetchAuthState(ctx context.Context) (*AuthState, error) {
	stateURL := e.baseURL + e.config.Custom["state_url"] + "?platform=CLI"
	body := []byte("{}")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stateURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	requestID := uuid.NewString()
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("X-Domain", "copilot.tencent.com")
	req.Header.Set("X-No-Authorization", "true")
	req.Header.Set("X-No-User-Id", "true")
	req.Header.Set("X-No-Enterprise-Id", "true")
	req.Header.Set("X-No-Department-Info", "true")
	req.Header.Set("X-Product", "SaaS")
	req.Header.Set("User-Agent", "CLI/2.63.2 CodeBuddy/2.63.2")
	req.Header.Set("X-Request-ID", requestID)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch auth state failed: status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data *struct {
			State   string `json:"state"`
			AuthURL string `json:"authUrl"`
		} `json:"data"`
	}

	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, err
	}

	if result.Code != 0 || result.Data == nil {
		return nil, fmt.Errorf("fetch auth state failed: %s", result.Msg)
	}

	return &AuthState{
		State:   result.Data.State,
		AuthURL: result.Data.AuthURL,
	}, nil
}

func (e *CodeBuddyExtractor) performLogin(page *rod.Page, cred *models.Credential) error {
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

func (e *CodeBuddyExtractor) pollForToken(ctx context.Context, state string) (map[string]interface{}, error) {
	tokenURL := e.baseURL + e.config.Custom["token_url"]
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

		payload := map[string]string{"state": state}
		body, err := json.Marshal(payload)
		if err != nil {
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(body))
		if err != nil {
			continue
		}

		requestID := uuid.NewString()
		req.Header.Set("Accept", "application/json, text/plain, */*")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set("X-Domain", "copilot.tencent.com")
		req.Header.Set("X-Product", "SaaS")
		req.Header.Set("User-Agent", "CLI/2.63.2 CodeBuddy/2.63.2")
		req.Header.Set("X-Request-ID", requestID)

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var result struct {
			Code int                    `json:"code"`
			Msg  string                 `json:"msg"`
			Data map[string]interface{} `json:"data"`
		}

		if err := json.Unmarshal(bodyBytes, &result); err != nil {
			continue
		}

		// Code 11217 = login pending
		if result.Code == 11217 {
			continue
		}

		// Code 0 = success
		if result.Code == 0 && result.Data != nil {
			return result.Data, nil
		}

		// Other error codes
		if result.Code != 0 {
			return nil, fmt.Errorf("polling failed: %s", result.Msg)
		}
	}

	return nil, fmt.Errorf("polling timeout after %d attempts", maxAttempts)
}

func (e *CodeBuddyExtractor) createToken(tokens map[string]interface{}, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "codebuddy"

	for k, v := range tokens {
		tokenData[k] = v
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "codebuddy",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}

// AuthState holds the state and auth URL
type AuthState struct {
	State   string
	AuthURL string
}
