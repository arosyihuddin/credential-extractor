package browser

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
)

// GoogleLoginSelectors holds selectors for Google login form
type GoogleLoginSelectors struct {
	Email         string
	EmailNext     string
	Password      string
	PasswordNext  string
	ConsentAllow  string
}

// PerformGoogleLogin performs Google OAuth login with email and password
// This is a shared function that can be used by any extractor that needs Google OAuth
func PerformGoogleLogin(page *rod.Page, email, password string, selectors GoogleLoginSelectors) error {
	// Wait for page to load
	time.Sleep(2 * time.Second)

	// Step 1: Enter email
	emailSelectors := []string{
		selectors.Email,
		"input[type='email']",
		"input[name='identifier']",
		"input[id='identifierId']",
	}

	var emailField *rod.Element
	for _, selector := range emailSelectors {
		if selector == "" {
			continue
		}
		elem, err := page.Timeout(10 * time.Second).Element(selector)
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
	if err := emailField.Input(email); err != nil {
		return fmt.Errorf("failed to input email: %w", err)
	}

	RandomDelay(500*time.Millisecond, 1*time.Second)

	// Click Next button
	emailNextSelectors := []string{
		selectors.EmailNext,
		"button#identifierNext",
		"button:contains('Next')",
		"button:contains('Berikutnya')", // Indonesian
	}

	var nextButton *rod.Element
	for _, selector := range emailNextSelectors {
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
		if err := page.Keyboard.Type(input.Enter); err != nil {
			return fmt.Errorf("failed to press Enter: %w", err)
		}
	}

	time.Sleep(3 * time.Second)

	// Step 2: Enter password
	passwordSelectors := []string{
		selectors.Password,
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
	if err := passwordField.Input(password); err != nil {
		return fmt.Errorf("failed to input password: %w", err)
	}

	RandomDelay(500*time.Millisecond, 1*time.Second)

	// Click Next/Sign in button
	passwordNextSelectors := []string{
		selectors.PasswordNext,
		"button#passwordNext",
		"button:contains('Next')",
		"button:contains('Sign in')",
		"button:contains('Berikutnya')", // Indonesian
		"button:contains('Masuk')",      // Indonesian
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
	if hasError, errorMsg := DetectLoginError(page); hasError {
		return fmt.Errorf("login failed: %s", errorMsg)
	}

	// Handle 2FA if present
	if Detect2FA(page) {
		// Get current URL for debugging
		currentURL := page.MustInfo().URL
		
		// Try to detect if browser is headless (best effort)
		// We check if the browser window is visible by checking viewport
		isHeadless := true // default assumption
		if viewport, err := page.Eval(`() => window.outerWidth > 0 && window.outerHeight > 0`); err == nil {
			isHeadless = !viewport.Value.Bool()
		}
		
		// Display detailed 2FA message
		fmt.Println("\n╔══════════════════════════════════════════════════════════════════╗")
		fmt.Println("║                                                                  ║")
		fmt.Println("║              ⚠️  2FA VERIFICATION REQUIRED ⚠️                   ║")
		fmt.Println("║                                                                  ║")
		fmt.Println("╚══════════════════════════════════════════════════════════════════╝")
		fmt.Println("")
		fmt.Println("📱 Google is asking for 2-Factor Authentication")
		fmt.Println("")
		fmt.Printf("🌐 Current page: %s\n", currentURL)
		fmt.Println("")
		
		// Browser visibility info
		if isHeadless {
			fmt.Println("🖥️  Browser Mode: HEADLESS (no visible window)")
			fmt.Println("    → You won't see a browser window")
			fmt.Println("    → 2FA must be completed on your phone/device")
			fmt.Println("    → Check for push notifications or use authenticator app")
		} else {
			fmt.Println("🖥️  Browser Mode: VISIBLE (browser window is open)")
			fmt.Println("    → Check the browser window to complete 2FA")
			fmt.Println("    → You should see the 2FA prompt in the browser")
		}
		fmt.Println("")
		
		fmt.Println("Please complete ONE of the following:")
		fmt.Println("  1️⃣  Enter the 6-digit code from your authenticator app")
		fmt.Println("  2️⃣  Approve the notification on your phone")
		fmt.Println("  3️⃣  Use your backup codes")
		fmt.Println("  4️⃣  Use security key (if configured)")
		fmt.Println("")
		fmt.Println("⏱️  Waiting for you to complete 2FA...")
		fmt.Println("    Timeout: 5 minutes (300 seconds)")
		fmt.Println("")
		fmt.Println("💡 Tips:")
		fmt.Println("  • Make sure you have access to your 2FA device")
		fmt.Println("  • Check your phone for push notifications")
		fmt.Println("  • If using authenticator app, open it now")
		fmt.Println("  • If timeout occurs, you can retry the extraction")
		fmt.Println("")
		fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
		fmt.Println("")
		
		if err := WaitForManualIntervention(page, 5*time.Minute); err != nil {
			return fmt.Errorf("2FA not completed: %w", err)
		}
		
		fmt.Println("")
		fmt.Println("✅ 2FA verification completed successfully!")
		fmt.Println("")
	}

	// Handle Google initial consent screen (Saya mengerti / I understand)
	time.Sleep(2 * time.Second)
	if err := HandleGoogleInitialConsent(page); err != nil {
		// Not critical, just log
		fmt.Printf("Note: Google initial consent handling: %v\n", err)
	}

	// Handle Google OAuth consent screen (Continue button for AWS access)
	time.Sleep(2 * time.Second)
	if err := HandleGoogleOAuthContinue(page); err != nil {
		// Not critical, just log
		fmt.Printf("Note: Google OAuth continue handling: %v\n", err)
	}

	// Handle general consent screen
	time.Sleep(2 * time.Second)
	consentSelectors := map[string]string{
		"consent_allow": selectors.ConsentAllow,
	}
	if err := HandleConsentScreen(page, consentSelectors); err != nil {
		// Not critical, just log
		fmt.Printf("Note: Consent screen handling: %v\n", err)
	}

	return nil
}

// HandleGoogleInitialConsent handles Google's initial consent screen
// Looks for "Saya mengerti" / "I understand" button
func HandleGoogleInitialConsent(page *rod.Page) error {
	// Check if we're on Google consent screen
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "google.com") && !strings.Contains(currentURL, "accounts.google") {
		return nil // Not on Google page
	}

	// Look for consent indicators in page content
	html, err := page.HTML()
	if err != nil {
		return fmt.Errorf("failed to get page HTML: %w", err)
	}

	// Check if this is the initial consent screen
	hasConsentText := strings.Contains(html, "Layanan tambahan Google Workspace") ||
		strings.Contains(html, "Additional Google Workspace services") ||
		strings.Contains(html, "Persyaratan Layanan Google") ||
		strings.Contains(html, "Google Terms of Service")

	if !hasConsentText {
		return nil // Not the initial consent screen
	}

	// Try to find "Saya mengerti" / "I understand" button
	consentSelectors := []string{
		"button:contains('Saya mengerti')",
		"button:contains('I understand')",
		"button.VfPpkd-LgbsSe span:contains('Saya mengerti')",
		"button.VfPpkd-LgbsSe span:contains('I understand')",
		"button[jsname='LgbsSe']:contains('Saya')",
		"button[jsname='LgbsSe']:contains('understand')",
	}

	for _, selector := range consentSelectors {
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			fmt.Println("Found Google initial consent button, clicking...")
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return fmt.Errorf("failed to click consent button: %w", err)
			}
			RandomDelay(2*time.Second, 3*time.Second)
			return nil
		}
	}

	return fmt.Errorf("consent button not found")
}

// HandleGoogleOAuthContinue handles "Continue" button on Google OAuth consent for AWS
func HandleGoogleOAuthContinue(page *rod.Page) error {
	// Check if we're on Google OAuth consent screen
	currentURL := page.MustInfo().URL
	if !strings.Contains(currentURL, "google.com") && !strings.Contains(currentURL, "accounts.google") {
		return nil // Not on Google page
	}

	// Look for AWS-specific consent indicators
	html, err := page.HTML()
	if err != nil {
		return fmt.Errorf("failed to get page HTML: %w", err)
	}

	// Check if this is AWS OAuth consent screen
	hasAWSConsent := strings.Contains(html, "Amazon Web Services") ||
		strings.Contains(html, "Sign in to Amazon Web Services") ||
		strings.Contains(html, "Google will allow Amazon Web Services")

	if !hasAWSConsent {
		return nil // Not the AWS OAuth consent screen
	}

	// Try to find "Continue" button
	continueSelectors := []string{
		"button:contains('Continue')",
		"button:contains('Lanjutkan')",
		"button.VfPpkd-LgbsSe span:contains('Continue')",
		"button.VfPpkd-LgbsSe span:contains('Lanjutkan')",
		"button[jsname='LgbsSe']:contains('Continue')",
		"button[jsname='LgbsSe']:contains('Lanjutkan')",
	}

	for _, selector := range continueSelectors {
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			fmt.Println("Found Google OAuth continue button, clicking...")
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return fmt.Errorf("failed to click continue button: %w", err)
			}
			RandomDelay(2*time.Second, 3*time.Second)
			return nil
		}
	}

	return fmt.Errorf("continue button not found")
}
