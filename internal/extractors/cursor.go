package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// CursorExtractor extracts credentials from Cursor using OAuth PKCE + Polling
type CursorExtractor struct {
	*BaseExtractor
}

// NewCursorExtractor creates a new Cursor extractor
func NewCursorExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *CursorExtractor {
	return &CursorExtractor{
		BaseExtractor: NewBaseExtractor("cursor", browserMgr, config, extractorCfg),
	}
}

// Extract performs the OAuth extraction for Cursor
func (e *CursorExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Cursor OAuth extraction for %s", cred.Email)

	// Validate credential
	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Generate PKCE codes
	e.Log("debug", "Generating PKCE codes")
	pkceCodes, err := oauth.GeneratePKCE()
	if err != nil {
		return nil, fmt.Errorf("failed to generate PKCE codes: %w", err)
	}

	// Generate UUID
	uuid, err := oauth.GenerateUUID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate UUID: %w", err)
	}

	// Build login URL
	loginURL := fmt.Sprintf("%s?challenge=%s&uuid=%s&mode=login&redirectTarget=cli",
		e.config.LoginURL, pkceCodes.CodeChallenge, uuid)
	e.Log("info", "Login URL: %s", loginURL)

	// Create page
	page, err := e.CreatePage(loginURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	// Wait for page to load
	e.Log("debug", "Waiting for page to load...")
	time.Sleep(3 * time.Second)

	// Check if we're redirected to authenticator
	currentURL := page.MustInfo().URL
	e.Log("debug", "Current URL: %s", currentURL)

	// If redirected to authenticator, need to login
	if e.config.Custom["authenticator_url"] != "" &&
		len(currentURL) > 0 && currentURL[:len(e.config.Custom["authenticator_url"])] == e.config.Custom["authenticator_url"] {
		e.Log("info", "Redirected to authenticator, performing login...")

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

		// Wait for redirect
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
			fmt.Println("Please solve the captcha in the browser window")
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

	// Now poll for tokens
	e.Log("info", "Polling for tokens...")
	pollURL := fmt.Sprintf("%s?uuid=%s&verifier=%s",
		e.config.Custom["poll_url"], uuid, pkceCodes.CodeVerifier)

	pollConfig := oauth.DefaultPollConfig()
	pollConfig.MaxAttempts = 150
	pollConfig.BaseDelay = 1 * time.Second

	tokensData, err := oauth.PollForTokens(ctx, pollURL, pollConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to poll for tokens: %w", err)
	}

	// Extract tokens from response
	token, err := e.parseTokens(tokensData, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to parse tokens: %w", err)
	}

	e.Log("info", "Extraction completed successfully for %s", cred.Email)
	return token, nil
}

// parseTokens parses the token response from Cursor
func (e *CursorExtractor) parseTokens(data map[string]interface{}, email string) (*models.Token, error) {
	// Extract access token
	accessToken := ""
	if val, ok := data["accessToken"]; ok {
		accessToken = fmt.Sprintf("%v", val)
	} else if val, ok := data["access_token"]; ok {
		accessToken = fmt.Sprintf("%v", val)
	}

	if accessToken == "" {
		return nil, fmt.Errorf("access token not found in response")
	}

	// Extract refresh token
	refreshToken := ""
	if val, ok := data["refreshToken"]; ok {
		refreshToken = fmt.Sprintf("%v", val)
	} else if val, ok := data["refresh_token"]; ok {
		refreshToken = fmt.Sprintf("%v", val)
	}

	// Extract sub (user ID)
	sub := ""
	if val, ok := data["sub"]; ok {
		sub = fmt.Sprintf("%v", val)
	} else if val, ok := data["user_id"]; ok {
		sub = fmt.Sprintf("%v", val)
	}

	// Create token structure
	cursorToken := &models.CursorToken{
		Type:         "cursor",
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		Timestamp:    time.Now().UnixMilli(),
		Sub:          sub,
	}

	// Convert to generic token
	tokenData := make(map[string]interface{})
	tokenData["type"] = cursorToken.Type
	tokenData["access_token"] = cursorToken.AccessToken
	if cursorToken.RefreshToken != "" {
		tokenData["refresh_token"] = cursorToken.RefreshToken
	}
	tokenData["timestamp"] = cursorToken.Timestamp
	if cursorToken.Sub != "" {
		tokenData["sub"] = cursorToken.Sub
	}

	// Marshal to JSON
	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal token: %w", err)
	}

	return &models.Token{
		Provider:  "cursor",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}
