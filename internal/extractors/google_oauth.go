package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// GoogleOAuthExtractor is a base extractor for Google OAuth providers (Gemini, Antigravity)
type GoogleOAuthExtractor struct {
	*BaseExtractor
	callbackPort int
}

// performGoogleLogin handles the Google login flow
func (e *GoogleOAuthExtractor) performGoogleLogin(page *rod.Page, cred *models.Credential) error {
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "accounts.google.com") {
		return nil
	}

	e.Log("info", "Google login required...")

	// Step 1: Enter email
	e.Log("debug", "Entering email...")
	emailSelectors := []string{
		e.config.Selectors["email"],
		"input[type='email']",
		"input[name='identifier']",
	}

	var emailField *rod.Element
	for _, selector := range emailSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			emailField = elem
			break
		}
	}

	if emailField == nil {
		return fmt.Errorf("email field not found")
	}

	if err := emailField.Focus(); err != nil {
		return fmt.Errorf("failed to focus email field: %w", err)
	}
	if err := emailField.Input(cred.Email); err != nil {
		return fmt.Errorf("failed to input email: %w", err)
	}

	browser.RandomDelay(500*time.Millisecond, 1*time.Second)

	// Click Next button
	nextSelectors := []string{
		e.config.Selectors["email_next"],
		"button#identifierNext",
		"button:contains('Next')",
	}

	var nextButton *rod.Element
	for _, selector := range nextSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			nextButton = elem
			break
		}
	}

	if nextButton != nil {
		if err := nextButton.Click(proto.InputMouseButtonLeft, 1); err != nil {
			return fmt.Errorf("failed to click Next: %w", err)
		}
	} else {
		// Try pressing Enter
		if err := page.Keyboard.Type(input.Enter); err != nil {
			return fmt.Errorf("failed to press Enter: %w", err)
		}
	}

	time.Sleep(3 * time.Second)

	// Step 2: Enter password
	e.Log("debug", "Entering password...")
	passwordSelectors := []string{
		e.config.Selectors["password"],
		"input[type='password']",
		"input[name='password']",
	}

	var passwordField *rod.Element
	for _, selector := range passwordSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(10 * time.Second).Element(selector)
		if err == nil && elem != nil {
			passwordField = elem
			break
		}
	}

	if passwordField == nil {
		return fmt.Errorf("password field not found")
	}

	if err := passwordField.Focus(); err != nil {
		return fmt.Errorf("failed to focus password field: %w", err)
	}
	if err := passwordField.Input(cred.Password); err != nil {
		return fmt.Errorf("failed to input password: %w", err)
	}

	browser.RandomDelay(500*time.Millisecond, 1*time.Second)

	// Click Next/Sign in button
	passwordNextSelectors := []string{
		e.config.Selectors["password_next"],
		"button#passwordNext",
		"button:contains('Next')",
		"button:contains('Sign in')",
	}

	var passwordNextButton *rod.Element
	for _, selector := range passwordNextSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			passwordNextButton = elem
			break
		}
	}

	if passwordNextButton != nil {
		if err := passwordNextButton.Click(proto.InputMouseButtonLeft, 1); err != nil {
			return fmt.Errorf("failed to click Next: %w", err)
		}
	} else {
		if err := page.Keyboard.Type(input.Enter); err != nil {
			return fmt.Errorf("failed to press Enter: %w", err)
		}
	}

	time.Sleep(5 * time.Second)

	// Check for errors
	if hasError, errorMsg := browser.DetectLoginError(page); hasError {
		return fmt.Errorf("login failed: %s", errorMsg)
	}

	// Handle 2FA if present
	if browser.Detect2FA(page) {
		e.Log("warn", "2FA detected - waiting for manual intervention...")
		fmt.Println("\n⚠️  2FA REQUIRED")
		fmt.Println("Please complete 2FA verification")
		if err := browser.WaitForManualIntervention(page, 5*time.Minute); err != nil {
			return fmt.Errorf("2FA not completed: %w", err)
		}
	}

	// Handle consent screen
	time.Sleep(2 * time.Second)
	if err := browser.HandleConsentScreen(page, e.config.Selectors); err != nil {
		e.Log("warn", "Failed to handle consent screen: %v", err)
	}

	return nil
}

// exchangeGoogleCode exchanges authorization code for tokens
func (e *GoogleOAuthExtractor) exchangeGoogleCode(ctx context.Context, code, redirectURI, clientID, clientSecret string) (map[string]interface{}, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("token exchange failed: %d: %s", resp.StatusCode, string(body))
	}

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	return result, nil
}

// GeminiExtractor extracts credentials from Gemini using Google OAuth
type GeminiExtractor struct {
	*GoogleOAuthExtractor
}

// NewGeminiExtractor creates a new Gemini extractor
func NewGeminiExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *GeminiExtractor {
	return &GeminiExtractor{
		GoogleOAuthExtractor: &GoogleOAuthExtractor{
			BaseExtractor: NewBaseExtractor("gemini", browserMgr, config, extractorCfg),
			callbackPort:  8085,
		},
	}
}

// SetCallbackPort sets a custom callback port
func (e *GeminiExtractor) SetCallbackPort(port int) {
	e.callbackPort = port
}

// Extract performs the OAuth extraction for Gemini
func (e *GeminiExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Gemini OAuth extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Generate state
	state, err := oauth.GenerateState()
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	// Start callback server
	callbackServer := oauth.NewCallbackServer(e.callbackPort)
	if err := callbackServer.Start(); err != nil {
		return nil, fmt.Errorf("failed to start callback server: %w", err)
	}
	defer callbackServer.Stop()

	redirectURI := callbackServer.GetCallbackURL("/oauth2callback")
	clientID := e.config.Custom["client_id"]
	clientSecret := e.config.Custom["client_secret"]
	scopes := e.config.Custom["scopes"]

	if clientID == "" {
		clientID = "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com"
	}
	if clientSecret == "" {
		clientSecret = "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"
	}
	if scopes == "" {
		scopes = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"
	}

	// Build authorization URL
	authParams := map[string]string{
		"client_id":     clientID,
		"response_type": "code",
		"redirect_uri":  redirectURI,
		"scope":         scopes,
		"state":         state,
		"access_type":   "offline",
		"prompt":        "consent",
	}

	authURL, err := oauth.BuildAuthURL("https://accounts.google.com/o/oauth2/v2/auth", authParams)
	if err != nil {
		return nil, fmt.Errorf("failed to build auth URL: %w", err)
	}

	e.Log("info", "Authorization URL: %s", authURL)

	// Navigate to auth URL
	page, err := e.CreatePage(authURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	time.Sleep(3 * time.Second)

	// Perform Google login
	if err := e.performGoogleLogin(page, cred); err != nil {
		return nil, err
	}

	// Wait for callback
	e.Log("info", "Waiting for OAuth callback...")
	callbackResult, err := callbackServer.WaitForCallback(5 * time.Minute)
	if err != nil {
		return nil, fmt.Errorf("failed to receive callback: %w", err)
	}

	if callbackResult.State != state {
		return nil, fmt.Errorf("state mismatch")
	}

	// Exchange code for tokens
	tokens, err := e.exchangeGoogleCode(ctx, callbackResult.Code, redirectURI, clientID, clientSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code: %w", err)
	}

	token, err := e.createToken(tokens, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully")
	return token, nil
}

func (e *GeminiExtractor) createToken(tokens map[string]interface{}, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "gemini"

	for k, v := range tokens {
		tokenData[k] = v
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "gemini",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}

// AntigravityExtractor extracts credentials from Antigravity using Google OAuth
type AntigravityExtractor struct {
	*GoogleOAuthExtractor
}

// NewAntigravityExtractor creates a new Antigravity extractor
func NewAntigravityExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *AntigravityExtractor {
	return &AntigravityExtractor{
		GoogleOAuthExtractor: &GoogleOAuthExtractor{
			BaseExtractor: NewBaseExtractor("antigravity", browserMgr, config, extractorCfg),
			callbackPort:  8086,
		},
	}
}

// SetCallbackPort sets a custom callback port
func (e *AntigravityExtractor) SetCallbackPort(port int) {
	e.callbackPort = port
}

// Extract performs the OAuth extraction for Antigravity
func (e *AntigravityExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Antigravity OAuth extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Generate state
	state, err := oauth.GenerateState()
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	// Start callback server
	callbackServer := oauth.NewCallbackServer(e.callbackPort)
	if err := callbackServer.Start(); err != nil {
		return nil, fmt.Errorf("failed to start callback server: %w", err)
	}
	defer callbackServer.Stop()

	redirectURI := callbackServer.GetCallbackURL("/oauth-callback")
	clientID := e.config.Custom["client_id"]
	clientSecret := e.config.Custom["client_secret"]
	scopes := e.config.Custom["scopes"]

	if scopes == "" {
		scopes = "https://www.googleapis.com/auth/cloud-platform"
	}

	// Build authorization URL
	authParams := map[string]string{
		"client_id":     clientID,
		"response_type": "code",
		"redirect_uri":  redirectURI,
		"scope":         scopes,
		"state":         state,
		"access_type":   "offline",
		"prompt":        "consent",
	}

	authURL, err := oauth.BuildAuthURL("https://accounts.google.com/o/oauth2/v2/auth", authParams)
	if err != nil {
		return nil, fmt.Errorf("failed to build auth URL: %w", err)
	}

	e.Log("info", "Authorization URL: %s", authURL)

	// Navigate to auth URL
	page, err := e.CreatePage(authURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	time.Sleep(3 * time.Second)

	// Perform Google login
	if err := e.performGoogleLogin(page, cred); err != nil {
		return nil, err
	}

	// Wait for callback
	e.Log("info", "Waiting for OAuth callback...")
	callbackResult, err := callbackServer.WaitForCallback(5 * time.Minute)
	if err != nil {
		return nil, fmt.Errorf("failed to receive callback: %w", err)
	}

	if callbackResult.State != state {
		return nil, fmt.Errorf("state mismatch")
	}

	// Exchange code for tokens
	tokens, err := e.exchangeGoogleCode(ctx, callbackResult.Code, redirectURI, clientID, clientSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code: %w", err)
	}

	token, err := e.createToken(tokens, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully")
	return token, nil
}

func (e *AntigravityExtractor) createToken(tokens map[string]interface{}, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "antigravity"

	for k, v := range tokens {
		tokenData[k] = v
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "antigravity",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}
