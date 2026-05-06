package browser

import (
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// DetectCaptcha checks if a captcha is present on the page
func DetectCaptcha(page *rod.Page) bool {
	utils.GetLogger().Debug("Checking for captcha...")

	// Common captcha indicators
	captchaSelectors := []string{
		"iframe[src*='recaptcha']",
		"iframe[src*='hcaptcha']",
		"iframe[src*='captcha']",
		"div[class*='captcha']",
		"div[id*='captcha']",
		".g-recaptcha",
		".h-captcha",
		"#captcha",
	}

	for _, selector := range captchaSelectors {
		elem, err := page.Timeout(2 * time.Second).Element(selector)
		if err == nil && elem != nil {
			utils.GetLogger().Warn("Captcha detected!")
			return true
		}
	}

	// Check page content for captcha keywords
	html, err := page.HTML()
	if err == nil {
		lowerHTML := strings.ToLower(html)
		captchaKeywords := []string{
			"recaptcha",
			"hcaptcha",
			"captcha",
			"verify you're human",
			"verify you are human",
			"prove you're not a robot",
		}

		for _, keyword := range captchaKeywords {
			if strings.Contains(lowerHTML, keyword) {
				utils.GetLogger().Warn("Captcha keyword detected in page content")
				return true
			}
		}
	}

	return false
}

// Detect2FA checks if 2FA verification is required
func Detect2FA(page *rod.Page) bool {
	currentURL := page.MustInfo().URL
	utils.GetLogger().Debugf("Checking for 2FA on URL: %s", currentURL)

	// CRITICAL FIX: Only detect 2FA on Google domains
	// This prevents false positives on AWS device authorization pages
	isGoogleDomain := strings.Contains(currentURL, "google.com") ||
		strings.Contains(currentURL, "accounts.google.com") ||
		strings.Contains(currentURL, "gstatic.com")

	if !isGoogleDomain {
		utils.GetLogger().Debugf("Not on Google domain, skipping 2FA detection")
		return false
	}

	// Explicitly exclude AWS device authorization pages
	awsDevicePatterns := []string{
		"awsapps.com/start",
		"/device?user_code=",
		"amazonaws.com/device",
	}

	for _, pattern := range awsDevicePatterns {
		if strings.Contains(currentURL, pattern) {
			utils.GetLogger().Debugf("Skipping 2FA detection on AWS device page")
			return false
		}
	}

	// Common 2FA indicators
	twoFASelectors := []string{
		"input[name*='code']",
		"input[name*='otp']",
		"input[name*='verification']",
		"input[name*='2fa']",
		"input[name*='mfa']",
		"input[placeholder*='code']",
		"input[placeholder*='verification']",
		"input[aria-label*='code']",
		"input[aria-label*='verification']",
	}

	for _, selector := range twoFASelectors {
		elem, err := page.Timeout(2 * time.Second).Element(selector)
		if err == nil && elem != nil {
			utils.GetLogger().Warnf("2FA input field detected with selector: %s", selector)
			return true
		}
	}

	// Check page content for 2FA keywords
	html, err := page.HTML()
	if err == nil {
		lowerHTML := strings.ToLower(html)
		twoFAKeywords := []string{
			"two-factor",
			"two factor",
			"2fa",
			"mfa",
			"multi-factor",
			"verification code",
			"authenticator",
			"security code",
			"enter the code",
			"enter code",
		}

		for _, keyword := range twoFAKeywords {
			if strings.Contains(lowerHTML, keyword) {
				utils.GetLogger().Warnf("2FA keyword detected: '%s' in page content", keyword)
				return true
			}
		}
	}

	// Check page title
	title, err := page.MustInfo().Title, nil
	if err == nil {
		lowerTitle := strings.ToLower(title)
		if strings.Contains(lowerTitle, "verification") ||
			strings.Contains(lowerTitle, "2fa") ||
			strings.Contains(lowerTitle, "authenticate") {
			utils.GetLogger().Warnf("2FA detected in page title: %s", title)
			return true
		}
	}

	return false
}

// DetectLoginError checks if login failed
func DetectLoginError(page *rod.Page) (bool, string) {
	utils.GetLogger().Debug("Checking for login errors...")

	// Common error selectors
	errorSelectors := []string{
		".error",
		".error-message",
		".alert-error",
		".alert-danger",
		"[role='alert']",
		".notification-error",
		"#error",
		"div[class*='error']",
		"span[class*='error']",
	}

	for _, selector := range errorSelectors {
		elem, err := page.Timeout(2 * time.Second).Element(selector)
		if err == nil && elem != nil {
			text, _ := elem.Text()
			if text != "" {
				utils.GetLogger().Warnf("Login error detected: %s", text)
				return true, text
			}
		}
	}

	// Check for common error keywords in page content
	html, err := page.HTML()
	if err == nil {
		lowerHTML := strings.ToLower(html)
		errorKeywords := []string{
			"invalid credentials",
			"incorrect password",
			"wrong password",
			"invalid email",
			"invalid username",
			"account locked",
			"account disabled",
			"login failed",
			"authentication failed",
		}

		for _, keyword := range errorKeywords {
			if strings.Contains(lowerHTML, keyword) {
				utils.GetLogger().Warnf("Login error keyword detected: %s", keyword)
				return true, keyword
			}
		}
	}

	return false, ""
}

// WaitForManualIntervention waits for user to manually solve captcha or 2FA
func WaitForManualIntervention(page *rod.Page, timeout time.Duration) error {
	utils.GetLogger().Infof("Waiting for manual intervention (timeout: %v)...", timeout)

	deadline := time.Now().Add(timeout)
	checkInterval := 5 * time.Second
	lastProgressUpdate := time.Now()
	progressInterval := 30 * time.Second // Show progress every 30 seconds

	for time.Now().Before(deadline) {
		// Check if captcha/2FA is still present
		hasCaptcha := DetectCaptcha(page)
		has2FA := Detect2FA(page)

		if !hasCaptcha && !has2FA {
			utils.GetLogger().Info("Manual intervention completed")
			return nil
		}

		// Check if we've been redirected (indicates success)
		currentURL := page.MustInfo().URL
		
		// CRITICAL FIX: More specific OAuth callback detection
		// Distinguish between OAuth "code=" and device flow "user_code="
		hasOAuthCode := (strings.Contains(currentURL, "?code=") ||
			strings.Contains(currentURL, "&code=")) &&
			!strings.Contains(currentURL, "user_code=")

		if strings.Contains(currentURL, "callback") ||
			hasOAuthCode ||
			strings.Contains(currentURL, "/success") {
			utils.GetLogger().Infof("Redirect detected to: %s", currentURL)
			utils.GetLogger().Info("Manual intervention successful")
			return nil
		}

		// Show progress indicator every 30 seconds
		remaining := time.Until(deadline)
		if time.Since(lastProgressUpdate) >= progressInterval {
			remainingSeconds := int(remaining.Seconds())
			minutes := remainingSeconds / 60
			seconds := remainingSeconds % 60
			
			fmt.Printf("⏳ Still waiting... (%dm %ds remaining)\n", minutes, seconds)
			
			// Show helpful reminder every minute
			if minutes > 0 && minutes%1 == 0 {
				if has2FA {
					fmt.Println("   💡 Reminder: Check your phone for 2FA notification")
				} else if hasCaptcha {
					fmt.Println("   💡 Reminder: Please complete the captcha verification")
				}
			}
			
			lastProgressUpdate = time.Now()
		}

		// Debug log (less frequent)
		utils.GetLogger().Debugf("Still waiting for manual intervention... (%v remaining)", remaining.Round(time.Second))
		
		// Wait before checking again
		time.Sleep(checkInterval)
	}

	return fmt.Errorf("timeout waiting for manual intervention")
}

// WaitForPageStable waits for page to become stable (no more loading)
func WaitForPageStable(page *rod.Page, timeout time.Duration) error {
	utils.GetLogger().Debug("Waiting for page to stabilize...")

	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		// Check if page is still loading
		loading, err := page.Eval(`() => document.readyState !== 'complete'`)
		if err == nil && loading.Value.Bool() {
			time.Sleep(500 * time.Millisecond)
			continue
		}

		// Check for loading indicators
		loadingSelectors := []string{
			".loading",
			".spinner",
			"[class*='loading']",
			"[class*='spinner']",
		}

		hasLoading := false
		for _, selector := range loadingSelectors {
			elem, err := page.Timeout(1 * time.Second).Element(selector)
			if err == nil && elem != nil {
				visible, _ := elem.Visible()
				if visible {
					hasLoading = true
					break
				}
			}
		}

		if !hasLoading {
			utils.GetLogger().Debug("Page is stable")
			return nil
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("timeout waiting for page to stabilize")
}
