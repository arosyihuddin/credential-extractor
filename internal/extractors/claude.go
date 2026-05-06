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
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// ClaudeExtractor extracts credentials from Claude using OAuth PKCE
type ClaudeExtractor struct {
	*BaseExtractor
	callbackPort int
}

// NewClaudeExtractor creates a new Claude extractor
func NewClaudeExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *ClaudeExtractor {
	return &ClaudeExtractor{
		BaseExtractor: NewBaseExtractor("claude", browserMgr, config, extractorCfg),
		callbackPort:  54545,
	}
}

// SetCallbackPort sets a custom callback port
func (e *ClaudeExtractor) SetCallbackPort(port int) {
	e.callbackPort = port
}

// Extract performs the OAuth extraction for Claude
func (e *ClaudeExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Claude OAuth extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Generate PKCE codes
	pkceCodes, err := oauth.GeneratePKCE()
	if err != nil {
		return nil, fmt.Errorf("failed to generate PKCE codes: %w", err)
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

	redirectURI := callbackServer.GetCallbackURL("/callback")
	clientID := e.config.Custom["client_id"]
	if clientID == "" {
		clientID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	}

	// Build authorization URL
	authParams := map[string]string{
		"client_id":             clientID,
		"response_type":         "code",
		"redirect_uri":          redirectURI,
		"scope":                 "openid email profile",
		"state":                 state,
		"code_challenge":        pkceCodes.CodeChallenge,
		"code_challenge_method": "S256",
	}

	authURL, err := oauth.BuildAuthURL(e.config.Custom["auth_url"], authParams)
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

	// Perform login if needed
	if err := e.performLogin(page, cred); err != nil {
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
	tokens, err := e.exchangeCodeForTokens(ctx, callbackResult.Code, redirectURI, pkceCodes.CodeVerifier, clientID)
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

func (e *ClaudeExtractor) performLogin(page *rod.Page, cred *models.Credential) error {
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "/login") {
		return nil
	}

	e.Log("info", "Login required...")
	form, err := browser.DetectLoginForm(page, e.config.Selectors)
	if err != nil {
		return fmt.Errorf("failed to detect login form: %w", err)
	}

	if err := browser.FillOAuthCredentials(page, form, cred.Email, cred.Password); err != nil {
		return fmt.Errorf("failed to fill credentials: %w", err)
	}

	if err := browser.SubmitOAuthForm(page, form); err != nil {
		return fmt.Errorf("failed to submit form: %w", err)
	}

	time.Sleep(5 * time.Second)

	if hasError, errorMsg := browser.DetectLoginError(page); hasError {
		return fmt.Errorf("login failed: %s", errorMsg)
	}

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

func (e *ClaudeExtractor) exchangeCodeForTokens(ctx context.Context, code, redirectURI, verifier, clientID string) (map[string]interface{}, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		e.config.Custom["token_url"], strings.NewReader(form.Encode()))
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

func (e *ClaudeExtractor) createToken(tokens map[string]interface{}, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "claude"

	for k, v := range tokens {
		tokenData[k] = v
	}

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "claude",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}
