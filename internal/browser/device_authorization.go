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

// AuthorizeDevice automates device authorization in browser
func AuthorizeDevice(page *rod.Page, userCode string, selectors map[string]string) error {
	utils.GetLogger().Info("Attempting to authorize device...")

	// Wait for page to stabilize
	time.Sleep(2 * time.Second)

	// Check if user code input is required
	if userCode != "" {
		if err := fillUserCode(page, userCode, selectors); err != nil {
			utils.GetLogger().Warnf("Failed to fill user code: %v", err)
			// Continue anyway, might be pre-filled
		}
	}

	// Wait a bit for any dynamic content
	RandomDelay(1*time.Second, 2*time.Second)

	// Try to find and click authorize button
	if err := clickAuthorizeButton(page, selectors); err != nil {
		return fmt.Errorf("failed to click authorize button: %w", err)
	}

	utils.GetLogger().Info("Device authorization completed")
	return nil
}

// fillUserCode fills the user code input field
func fillUserCode(page *rod.Page, userCode string, selectors map[string]string) error {
	utils.GetLogger().Debugf("Filling user code: %s", userCode)

	// Try to find user code input field
	userCodeSelectors := []string{
		selectors["user_code"],
		"input[name='user_code']",
		"input[name='code']",
		"input[placeholder*='code']",
		"input[placeholder*='Code']",
		"input[id='user_code']",
		"input[id='code']",
	}

	var codeField *rod.Element
	for _, selector := range userCodeSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			codeField = elem
			utils.GetLogger().Debugf("Found user code field: %s", selector)
			break
		}
	}

	if codeField == nil {
		return fmt.Errorf("user code field not found")
	}

	// Focus and fill with human-like behavior
	if err := codeField.Focus(); err != nil {
		return fmt.Errorf("failed to focus user code field: %w", err)
	}

	RandomDelay(300*time.Millisecond, 700*time.Millisecond)

	// Type each character with random delay
	for _, char := range userCode {
		if err := codeField.Input(string(char)); err != nil {
			return fmt.Errorf("failed to type character: %w", err)
		}
		RandomDelay(80*time.Millisecond, 200*time.Millisecond)
	}

	RandomDelay(500*time.Millisecond, 1*time.Second)

	// Try to submit (press Enter or find submit button)
	submitSelectors := []string{
		selectors["submit"],
		"button[type='submit']",
		"button:contains('Continue')",
		"button:contains('Next')",
		"button:contains('Submit')",
	}

	for _, selector := range submitSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(2 * time.Second).Element(selector)
		if err == nil && elem != nil {
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err == nil {
				utils.GetLogger().Debug("Clicked submit button after user code")
				return nil
			}
		}
	}

	// Fallback: press Enter
	if err := page.Keyboard.Type(input.Enter); err != nil {
		utils.GetLogger().Warnf("Failed to press Enter: %v", err)
	}

	return nil
}

// clickAuthorizeButton finds and clicks the authorize/allow button
func clickAuthorizeButton(page *rod.Page, selectors map[string]string) error {
	utils.GetLogger().Debug("Looking for authorize button...")

	// Common authorize button selectors
	authorizeSelectors := []string{
		selectors["authorize"],
		selectors["consent_allow"],
		"button[name='authorize']",
		"button[value='authorize']",
		"button:contains('Authorize')",
		"button:contains('Allow')",
		"button:contains('Confirm')",
		"button:contains('Accept')",
		"button:contains('Continue')",
		"button:contains('授权')", // Chinese
		"button:contains('允许')", // Chinese
		"input[type='submit'][value='Authorize']",
		"input[type='submit'][value='Allow']",
		"a:contains('Authorize')",
		"a:contains('Allow')",
		"[data-action='allow']",
		"[data-action='authorize']",
	}

	// Try each selector
	for _, selector := range authorizeSelectors {
		if selector == "" {
			continue
		}

		elem, err := page.Timeout(3 * time.Second).Element(selector)
		if err != nil {
			continue
		}

		if elem == nil {
			continue
		}

		// Check if element is visible
		visible, err := elem.Visible()
		if err != nil || !visible {
			continue
		}

		utils.GetLogger().Debugf("Found authorize button: %s", selector)

		// Scroll to element
		if err := elem.ScrollIntoView(); err != nil {
			utils.GetLogger().Warnf("Failed to scroll to button: %v", err)
		}

		RandomDelay(500*time.Millisecond, 1*time.Second)

		// Move mouse to element (human-like)
		if err := elem.MoveMouseOut(); err != nil {
			utils.GetLogger().Warnf("Failed to move mouse: %v", err)
		}

		RandomDelay(200*time.Millisecond, 500*time.Millisecond)

		// Click
		if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
			utils.GetLogger().Warnf("Failed to click authorize button: %v", err)
			continue
		}

		utils.GetLogger().Info("Clicked authorize button successfully")
		RandomDelay(1*time.Second, 2*time.Second)
		return nil
	}

	return fmt.Errorf("authorize button not found")
}

// DetectAuthorizationPage checks if we're on an authorization page
func DetectAuthorizationPage(page *rod.Page) bool {
	utils.GetLogger().Debug("Detecting authorization page...")

	// Get page content
	html, err := page.HTML()
	if err != nil {
		return false
	}

	lowerHTML := strings.ToLower(html)

	// Common authorization page indicators
	indicators := []string{
		"authorize",
		"authorization",
		"grant access",
		"allow access",
		"permissions",
		"device code",
		"user code",
		"verification code",
		"授权", // Chinese
		"许可", // Chinese
	}

	for _, indicator := range indicators {
		if strings.Contains(lowerHTML, indicator) {
			utils.GetLogger().Debug("Authorization page detected")
			return true
		}
	}

	// Check page title
	title, err := page.MustInfo().Title, nil
	if err == nil {
		lowerTitle := strings.ToLower(title)
		for _, indicator := range indicators {
			if strings.Contains(lowerTitle, indicator) {
				utils.GetLogger().Debug("Authorization page detected from title")
				return true
			}
		}
	}

	return false
}

// WaitForAuthorizationComplete waits for authorization to complete
func WaitForAuthorizationComplete(page *rod.Page, timeout time.Duration) error {
	utils.GetLogger().Infof("Waiting for authorization to complete (timeout: %v)...", timeout)

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		currentURL := page.MustInfo().URL

		// Check for success indicators in URL
		if strings.Contains(currentURL, "success") ||
			strings.Contains(currentURL, "complete") ||
			strings.Contains(currentURL, "authorized") ||
			strings.Contains(currentURL, "callback") {
			utils.GetLogger().Info("Authorization completed (detected from URL)")
			return nil
		}

		// Check page content for success messages
		html, err := page.HTML()
		if err == nil {
			lowerHTML := strings.ToLower(html)
			successIndicators := []string{
				"authorization successful",
				"successfully authorized",
				"access granted",
				"you're all set",
				"authorization complete",
				"授权成功", // Chinese
			}

			for _, indicator := range successIndicators {
				if strings.Contains(lowerHTML, indicator) {
					utils.GetLogger().Info("Authorization completed (detected from content)")
					return nil
				}
			}
		}

		// Check if we're still on authorization page
		if !DetectAuthorizationPage(page) {
			utils.GetLogger().Info("No longer on authorization page, assuming complete")
			return nil
		}

		time.Sleep(1 * time.Second)
	}

	return fmt.Errorf("timeout waiting for authorization to complete")
}

// HandleAWSAuthorizationCode handles AWS authorization code verification screen
// Looks for "Confirm and continue" button with the authorization code
func HandleAWSAuthorizationCode(page *rod.Page) error {
	utils.GetLogger().Info("Checking for AWS authorization code screen...")

	// Wait for page to stabilize
	time.Sleep(2 * time.Second)

	// Check if we're on AWS authorization page
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "amazonaws.com") && !strings.Contains(currentURL, "awsapps.com") {
		utils.GetLogger().Debug("Not on AWS page, skipping authorization code handling")
		return nil
	}

	// Look for authorization code indicators
	html, err := page.HTML()
	if err != nil {
		return fmt.Errorf("failed to get page HTML: %w", err)
	}

	// Check if this is the authorization code verification screen
	hasAuthCode := strings.Contains(html, "Authorization requested") ||
		strings.Contains(html, "Confirm this code matches") ||
		strings.Contains(html, "cli_verification_btn") ||
		strings.Contains(html, "accept-user-code")

	if !hasAuthCode {
		utils.GetLogger().Debug("Not on authorization code screen")
		return nil
	}

	utils.GetLogger().Info("Found AWS authorization code screen")

	// Try to find "Confirm and continue" button
	confirmSelectors := []string{
		"button#cli_verification_btn",
		"button[data-analytics='accept-user-code']",
		"button[type='submit']:contains('Confirm and continue')",
		"button.awsui_button_vjswe_1atja_157:contains('Confirm')",
		"button:contains('Confirm and continue')",
	}

	for _, selector := range confirmSelectors {
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			utils.GetLogger().Info("Found 'Confirm and continue' button, clicking...")
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return fmt.Errorf("failed to click confirm button: %w", err)
			}
			RandomDelay(2*time.Second, 3*time.Second)
			return nil
		}
	}

	return fmt.Errorf("confirm button not found")
}

// HandleAWSPermissionGrant handles "Allow access" button for Kiro IDE
func HandleAWSPermissionGrant(page *rod.Page) error {
	utils.GetLogger().Info("Checking for AWS permission grant screen...")

	// Wait for page to stabilize
	time.Sleep(2 * time.Second)

	// Check if we're on AWS page
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "amazonaws.com") && !strings.Contains(currentURL, "awsapps.com") {
		utils.GetLogger().Debug("Not on AWS page, skipping permission grant handling")
		return nil
	}

	// Look for permission grant indicators
	html, err := page.HTML()
	if err != nil {
		return fmt.Errorf("failed to get page HTML: %w", err)
	}

	// Check if this is the permission grant screen
	hasPermissionGrant := strings.Contains(html, "Allow Kiro IDE to access your data") ||
		strings.Contains(html, "allow-access-button") ||
		strings.Contains(html, "consent-allow-access") ||
		strings.Contains(html, "By choosing Allow access")

	if !hasPermissionGrant {
		utils.GetLogger().Debug("Not on permission grant screen")
		return nil
	}

	utils.GetLogger().Info("Found AWS permission grant screen")

	// Try to find "Allow access" button
	allowSelectors := []string{
		"button[data-testid='allow-access-button']",
		"button[data-analytics='consent-allow-access']",
		"button[type='submit']:contains('Allow access')",
		"button.awsui_variant-primary_vjswe_1atja_235:contains('Allow')",
		"button:contains('Allow access')",
	}

	for _, selector := range allowSelectors {
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			utils.GetLogger().Info("Found 'Allow access' button, clicking...")
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return fmt.Errorf("failed to click allow button: %w", err)
			}
			RandomDelay(2*time.Second, 3*time.Second)
			return nil
		}
	}

	return fmt.Errorf("allow access button not found")
}

// DetectAWSSuccessScreen detects "Request approved" success message
func DetectAWSSuccessScreen(page *rod.Page) (bool, error) {
	utils.GetLogger().Debug("Checking for AWS success screen...")

	// Check if we're on AWS page
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "amazonaws.com") && !strings.Contains(currentURL, "awsapps.com") {
		return false, nil
	}

	// Look for success indicators
	html, err := page.HTML()
	if err != nil {
		return false, fmt.Errorf("failed to get page HTML: %w", err)
	}

	// Check for success messages
	successIndicators := []string{
		"Request approved",
		"Kiro IDE can now access your data",
		"awsui-context-alert",
		"awsui_type-success",
		"Authorization successful",
		"You can close this window",
	}

	lowerHTML := strings.ToLower(html)
	for _, indicator := range successIndicators {
		if strings.Contains(lowerHTML, strings.ToLower(indicator)) {
			utils.GetLogger().Info("AWS success screen detected!")
			return true, nil
		}
	}

	return false, nil
}
