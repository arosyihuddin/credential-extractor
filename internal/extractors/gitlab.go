package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
)

// GitLabExtractor extracts credentials from GitLab using OAuth PKCE
type GitLabExtractor struct {
	*BaseExtractor
	callbackPort int
}

// NewGitLabExtractor creates a new GitLab extractor
func NewGitLabExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *GitLabExtractor {
	return &GitLabExtractor{
		BaseExtractor: NewBaseExtractor("gitlab", browserMgr, config, extractorCfg),
		callbackPort:  17171,
	}
}

// SetCallbackPort sets a custom callback port
func (e *GitLabExtractor) SetCallbackPort(port int) {
	e.callbackPort = port
}

// Extract performs the OAuth extraction for GitLab
func (e *GitLabExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting GitLab extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Note: GitLab OAuth requires a registered application
	// For now, we'll use direct login approach
	e.Log("warn", "GitLab using direct login (OAuth requires registered application)")

	// Navigate to login page
	page, err := e.CreatePage(e.config.LoginURL)
	if err != nil {
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	time.Sleep(3 * time.Second)

	// Perform login
	if err := e.performLogin(page, cred); err != nil {
		return nil, err
	}

	// Extract session cookies
	e.Log("info", "Extracting session cookies...")
	cookies, err := page.Cookies([]string{})
	if err != nil {
		return nil, fmt.Errorf("failed to get cookies: %w", err)
	}

	// Create token from cookies
	token, err := e.createTokenFromCookies(cookies, cred.Email)
	if err != nil {
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully")
	return token, nil
}

func (e *GitLabExtractor) performLogin(page *rod.Page, cred *models.Credential) error {
	e.Log("info", "Performing GitLab login...")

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

	// Handle 2FA if present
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

func (e *GitLabExtractor) createTokenFromCookies(cookies []*proto.NetworkCookie, email string) (*models.Token, error) {
	// Find GitLab session cookie
	var sessionCookie string
	for _, cookie := range cookies {
		if cookie.Name == "_gitlab_session" {
			sessionCookie = cookie.Value
			break
		}
	}

	if sessionCookie == "" {
		// If no specific session cookie, collect all cookies
		var cookieParts []string
		for _, cookie := range cookies {
			cookieParts = append(cookieParts, fmt.Sprintf("%s=%s", cookie.Name, cookie.Value))
		}
		sessionCookie = strings.Join(cookieParts, "; ")
	}

	if sessionCookie == "" {
		return nil, fmt.Errorf("no session cookies found")
	}

	tokenData := make(map[string]interface{})
	tokenData["type"] = "gitlab"
	tokenData["session_cookie"] = sessionCookie

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "gitlab",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}
