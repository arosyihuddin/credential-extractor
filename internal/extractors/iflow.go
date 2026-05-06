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

	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// IFlowExtractor extracts credentials from iFlow using OAuth
type IFlowExtractor struct {
	*BaseExtractor
	callbackPort int
}

// NewIFlowExtractor creates a new iFlow extractor
func NewIFlowExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *IFlowExtractor {
	return &IFlowExtractor{
		BaseExtractor: NewBaseExtractor("iflow", browserMgr, config, extractorCfg),
		callbackPort:  11451, // Default port
	}
}

// SetCallbackPort sets a custom callback port
func (e *IFlowExtractor) SetCallbackPort(port int) {
	e.callbackPort = port
}

// Extract performs the OAuth extraction for iFlow
func (e *IFlowExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting iFlow OAuth extraction for %s", cred.Email)

	// Validate credential
	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Generate state
	state, err := oauth.GenerateState()
	if err != nil {
		return nil, fmt.Errorf("failed to generate state: %w", err)
	}

	// Start callback server
	e.Log("debug", "Starting OAuth callback server on port %d", e.callbackPort)
	callbackServer := oauth.NewCallbackServer(e.callbackPort)
	if err := callbackServer.Start(); err != nil {
		return nil, fmt.Errorf("failed to start callback server: %w", err)
	}
	defer callbackServer.Stop()

	// Build redirect URI
	redirectURI := callbackServer.GetCallbackURL("/oauth2callback")
	e.Log("debug", "Redirect URI: %s", redirectURI)

	// Build authorization URL
	clientID := e.config.Custom["client_id"]
	if clientID == "" {
		clientID = "10009311001" // Default iFlow client ID
	}

	authParams := url.Values{}
	authParams.Set("loginMethod", "phone")
	authParams.Set("type", "phone")
	authParams.Set("redirect", redirectURI)
	authParams.Set("state", state)
	authParams.Set("client_id", clientID)

	authURL := fmt.Sprintf("%s?%s", e.config.Custom["auth_url"], authParams.Encode())
	e.Log("info", "Authorization URL: %s", authURL)

	// Create page and navigate to auth URL
	page, err := e.CreatePage(authURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	// Wait for page to load
	e.Log("debug", "Waiting for page to load...")
	time.Sleep(3 * time.Second)

	// Check if we need to login
	currentURL := page.MustInfo().URL
	e.Log("debug", "Current URL: %s", currentURL)

	// If we're on login page, perform login
	if strings.Contains(currentURL, "/login") || strings.Contains(currentURL, "/oauth") {
		e.Log("info", "Login required, filling credentials...")

		// Detect login form
		form, err := browser.DetectLoginForm(page, e.config.Selectors)
		if err != nil {
			return nil, fmt.Errorf("failed to detect login form: %w", err)
		}

		// Fill credentials
		if err := browser.FillOAuthCredentials(page, form, cred.Email, cred.Password); err != nil {
			return nil, fmt.Errorf("failed to fill credentials: %w", err)
		}

		// Submit form
		if err := browser.SubmitOAuthForm(page, form); err != nil {
			return nil, fmt.Errorf("failed to submit form: %w", err)
		}

		// Wait for authentication
		e.Log("info", "Waiting for authentication...")
		time.Sleep(5 * time.Second)

		// Check for errors
		if hasError, errorMsg := browser.DetectLoginError(page); hasError {
			return nil, fmt.Errorf("login failed: %s", errorMsg)
		}

		// Check for captcha/2FA
		if browser.DetectCaptcha(page) {
			e.Log("warn", "Captcha detected - waiting for manual intervention...")
			fmt.Println("\n⚠️  CAPTCHA DETECTED")
			fmt.Println("Please solve the captcha")
			fmt.Println("Waiting for up to 5 minutes...")

			if err := browser.WaitForManualIntervention(page, 5*time.Minute); err != nil {
				return nil, fmt.Errorf("captcha not solved: %w", err)
			}
		}

		if browser.Detect2FA(page) {
			e.Log("warn", "2FA detected - waiting for manual intervention...")
			fmt.Println("\n⚠️  2FA REQUIRED")
			fmt.Println("Please complete 2FA verification")
			fmt.Println("Waiting for up to 5 minutes...")

			if err := browser.WaitForManualIntervention(page, 5*time.Minute); err != nil {
				return nil, fmt.Errorf("2FA not completed: %w", err)
			}
		}
	}

	// Wait for OAuth callback
	e.Log("info", "Waiting for OAuth callback...")
	callbackResult, err := callbackServer.WaitForCallback(5 * time.Minute)
	if err != nil {
		return nil, fmt.Errorf("failed to receive callback: %w", err)
	}

	// Verify state
	if callbackResult.State != state {
		return nil, fmt.Errorf("state mismatch: expected %s, got %s", state, callbackResult.State)
	}

	e.Log("debug", "Received authorization code: %s", callbackResult.Code[:10]+"...")

	// Exchange code for tokens
	tokens, err := e.exchangeCodeForTokens(ctx, callbackResult.Code, redirectURI)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange code for tokens: %w", err)
	}

	// Optionally get API key
	if apiKeyURL := e.config.Custom["api_key_url"]; apiKeyURL != "" {
		e.Log("debug", "Fetching API key...")
		apiKey, err := e.getAPIKey(ctx, tokens.AccessToken)
		if err != nil {
			e.Log("warn", "Failed to get API key: %v", err)
		} else {
			tokens.APIKey = apiKey
		}
	}

	// Create token structure
	token, err := e.createToken(tokens, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully for %s", cred.Email)
	return token, nil
}

// exchangeCodeForTokens exchanges authorization code for access/refresh tokens
func (e *IFlowExtractor) exchangeCodeForTokens(ctx context.Context, code, redirectURI string) (*iFlowTokens, error) {
	clientID := e.config.Custom["client_id"]
	clientSecret := e.config.Custom["client_secret"]
	if clientSecret == "" {
		clientSecret = "4Z3YjXycVsQvyGF1etiNlIBB4RsqSDtW" // Default
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		e.config.Custom["token_url"], strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create token request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute token request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("token exchange failed: status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode token response: %w", err)
	}

	return &iFlowTokens{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		TokenType:    tokenResp.TokenType,
		ExpiresIn:    tokenResp.ExpiresIn,
	}, nil
}

// getAPIKey fetches the API key using the access token
func (e *IFlowExtractor) getAPIKey(ctx context.Context, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.config.Custom["api_key_url"], nil)
	if err != nil {
		return "", fmt.Errorf("failed to create API key request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to execute API key request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("API key request failed: status %d: %s", resp.StatusCode, string(body))
	}

	var apiKeyResp struct {
		Data struct {
			APIKey string `json:"apiKey"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&apiKeyResp); err != nil {
		return "", fmt.Errorf("failed to decode API key response: %w", err)
	}

	return apiKeyResp.Data.APIKey, nil
}

// createToken creates the final token structure
func (e *IFlowExtractor) createToken(tokens *iFlowTokens, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "iflow"
	tokenData["access_token"] = tokens.AccessToken
	if tokens.RefreshToken != "" {
		tokenData["refresh_token"] = tokens.RefreshToken
	}
	if tokens.APIKey != "" {
		tokenData["api_key"] = tokens.APIKey
	}
	if tokens.TokenType != "" {
		tokenData["token_type"] = tokens.TokenType
	}
	if tokens.ExpiresIn > 0 {
		tokenData["expires_in"] = tokens.ExpiresIn
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal token: %w", err)
	}

	return &models.Token{
		Provider:  "iflow",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}

// iFlowTokens holds iFlow OAuth tokens
type iFlowTokens struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int
	APIKey       string
}
