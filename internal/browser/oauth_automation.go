package browser

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// OAuthLoginForm represents detected OAuth login form elements
type OAuthLoginForm struct {
	EmailField    *rod.Element
	PasswordField *rod.Element
	SubmitButton  *rod.Element
	NextButton    *rod.Element // For multi-step forms (e.g., Google)
}

// DetectLoginForm detects login form elements on the page
func DetectLoginForm(page *rod.Page, selectors map[string]string) (*OAuthLoginForm, error) {
	utils.GetLogger().Debug("Detecting login form elements...")

	form := &OAuthLoginForm{}

	// Try to find email field
	emailSelectors := []string{
		selectors["email"],
		"input[type='email']",
		"input[name='email']",
		"input[name='username']",
		"input[name='login']",
		"input[id='email']",
		"input[id='username']",
	}

	for _, selector := range emailSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			form.EmailField = elem
			utils.GetLogger().Debugf("Found email field: %s", selector)
			break
		}
	}

	// Try to find password field
	passwordSelectors := []string{
		selectors["password"],
		"input[type='password']",
		"input[name='password']",
		"input[id='password']",
	}

	for _, selector := range passwordSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			form.PasswordField = elem
			utils.GetLogger().Debugf("Found password field: %s", selector)
			break
		}
	}

	// Try to find submit button
	submitSelectors := []string{
		selectors["submit"],
		"button[type='submit']",
		"input[type='submit']",
		"button:contains('Sign in')",
		"button:contains('Log in')",
		"button:contains('Login')",
		"button:contains('Continue')",
	}

	for _, selector := range submitSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			form.SubmitButton = elem
			utils.GetLogger().Debugf("Found submit button: %s", selector)
			break
		}
	}

	// Try to find next button (for multi-step forms)
	nextSelectors := []string{
		selectors["email_next"],
		"button#identifierNext",
		"button:contains('Next')",
		"button[name='next']",
	}

	for _, selector := range nextSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(2 * time.Second).Element(selector)
		if err == nil && elem != nil {
			form.NextButton = elem
			utils.GetLogger().Debugf("Found next button: %s", selector)
			break
		}
	}

	// Validate that we found at least email field
	if form.EmailField == nil {
		return nil, fmt.Errorf("could not detect email field")
	}

	return form, nil
}

// FillOAuthCredentials fills OAuth login form with credentials
func FillOAuthCredentials(page *rod.Page, form *OAuthLoginForm, email, password string) error {
	utils.GetLogger().Info("Filling OAuth credentials...")

	// Fill email field
	if form.EmailField != nil {
		utils.GetLogger().Debug("Filling email field")
		if err := HumanType(page, "", email); err != nil {
			// Try direct input if HumanType fails
			if err := form.EmailField.Focus(); err != nil {
				return fmt.Errorf("failed to focus email field: %w", err)
			}
			if err := form.EmailField.Input(email); err != nil {
				return fmt.Errorf("failed to fill email: %w", err)
			}
		}
		RandomDelay(500*time.Millisecond, 1*time.Second)
	}

	// Check if this is a multi-step form (has Next button)
	if form.NextButton != nil {
		utils.GetLogger().Debug("Multi-step form detected, clicking Next")
		if err := form.NextButton.Click(proto.InputMouseButtonLeft, 1); err != nil {
			return fmt.Errorf("failed to click Next button: %w", err)
		}
		RandomDelay(2*time.Second, 3*time.Second)

		// Wait for password field to appear
		passwordSelectors := []string{
			"input[type='password']",
			"input[name='password']",
		}
		for _, selector := range passwordSelectors {
			elem, err := page.Timeout(10 * time.Second).Element(selector)
			if err == nil && elem != nil {
				form.PasswordField = elem
				break
			}
		}
	}

	// Fill password field
	if form.PasswordField != nil {
		utils.GetLogger().Debug("Filling password field")
		if err := form.PasswordField.Focus(); err != nil {
			return fmt.Errorf("failed to focus password field: %w", err)
		}
		if err := form.PasswordField.Input(password); err != nil {
			return fmt.Errorf("failed to fill password: %w", err)
		}
		RandomDelay(500*time.Millisecond, 1*time.Second)
	} else {
		return fmt.Errorf("password field not found")
	}

	return nil
}

// SubmitOAuthForm submits the OAuth login form
func SubmitOAuthForm(page *rod.Page, form *OAuthLoginForm) error {
	utils.GetLogger().Info("Submitting OAuth form...")

	if form.SubmitButton != nil {
		utils.GetLogger().Debug("Clicking submit button")
		if err := HumanClick(page, ""); err != nil {
			// Try direct click if HumanClick fails
			if err := form.SubmitButton.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return fmt.Errorf("failed to click submit button: %w", err)
			}
		}
	} else {
		// Try pressing Enter on password field
		utils.GetLogger().Debug("No submit button found, pressing Enter")
		if form.PasswordField != nil {
			if err := page.Keyboard.Type(input.Enter); err != nil {
				return fmt.Errorf("failed to press Enter: %w", err)
			}
		} else {
			return fmt.Errorf("no submit button or password field found")
		}
	}

	RandomDelay(1*time.Second, 2*time.Second)
	return nil
}

// WaitForOAuthRedirect waits for OAuth redirect or callback
func WaitForOAuthRedirect(page *rod.Page, expectedURLs []string, timeout time.Duration) error {
	utils.GetLogger().Infof("Waiting for OAuth redirect (timeout: %v)...", timeout)

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		currentURL := page.MustInfo().URL

		// Check if we've been redirected to expected URL
		for _, expectedURL := range expectedURLs {
			if strings.Contains(currentURL, expectedURL) {
				utils.GetLogger().Infof("Redirected to: %s", currentURL)
				return nil
			}
		}

		// Check for common OAuth callback patterns
		if strings.Contains(currentURL, "code=") ||
			strings.Contains(currentURL, "callback") ||
			strings.Contains(currentURL, "oauth") {
			utils.GetLogger().Infof("OAuth callback detected: %s", currentURL)
			return nil
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("timeout waiting for OAuth redirect")
}

// ExtractTokensFromPage extracts tokens from page (localStorage, cookies, etc.)
func ExtractTokensFromPage(page *rod.Page) (map[string]interface{}, error) {
	utils.GetLogger().Debug("Extracting tokens from page...")

	// Try to extract from localStorage
	result, err := page.Eval(`() => {
		const tokens = {};
		
		// Common token keys in localStorage
		const tokenKeys = [
			'accessToken', 'access_token', 'auth_token',
			'refreshToken', 'refresh_token',
			'idToken', 'id_token',
			'token', 'authToken',
			'sub', 'user_id', 'userId'
		];
		
		for (const key of tokenKeys) {
			const value = localStorage.getItem(key);
			if (value) {
				tokens[key] = value;
			}
		}
		
		// Try to get all localStorage items
		for (let i = 0; i < localStorage.length; i++) {
			const key = localStorage.key(i);
			if (key && (key.includes('token') || key.includes('auth'))) {
				tokens[key] = localStorage.getItem(key);
			}
		}
		
		return tokens;
	}`)

	if err != nil {
		return nil, fmt.Errorf("failed to extract tokens from localStorage: %w", err)
	}

	tokens := make(map[string]interface{})
	if result.Value.Str() != "" {
		// Parse JSON result
		if err := result.Value.Unmarshal(&tokens); err != nil {
			utils.GetLogger().Warnf("Failed to parse localStorage tokens: %v", err)
		}
	}

	utils.GetLogger().Debugf("Extracted %d tokens from localStorage", len(tokens))
	return tokens, nil
}

// HandleConsentScreen handles OAuth consent screen (auto-click Allow/Authorize)
func HandleConsentScreen(page *rod.Page, selectors map[string]string) error {
	utils.GetLogger().Debug("Checking for consent screen...")

	// Wait a bit for consent screen to appear
	time.Sleep(2 * time.Second)

	// Try to find consent/allow button
	consentSelectors := []string{
		selectors["consent_allow"],
		selectors["consent_authorize"],
		"button:contains('Allow')",
		"button:contains('Authorize')",
		"button:contains('Accept')",
		"button:contains('Continue')",
		"button[value='Authorize']",
		"button[data-action='allow']",
	}

	for _, selector := range consentSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			utils.GetLogger().Info("Consent screen detected, clicking Allow/Authorize")
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
				utils.GetLogger().Warnf("Failed to click consent button: %v", err)
				continue
			}
			RandomDelay(1*time.Second, 2*time.Second)
			return nil
		}
	}

	utils.GetLogger().Debug("No consent screen detected")
	return nil
}
