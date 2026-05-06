package extractors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/google/uuid"
	"github.com/router-for-me/credential-extractor/internal/browser"
	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/oauth"
)

// KiroExtractor extracts credentials from Kiro using AWS SSO OIDC
type KiroExtractor struct {
	*BaseExtractor
	callbackPort int
	fingerprint  *oauth.FingerprintData
}

// NewKiroExtractor creates a new Kiro extractor
func NewKiroExtractor(
	browserMgr *browser.Manager,
	config *models.ProviderConfig,
	extractorCfg *models.ExtractorsConfig,
) *KiroExtractor {
	// Load or generate fingerprint
	fingerprint, err := oauth.GetOrCreateFingerprint("")
	if err != nil {
		// Fallback to generating new one
		fingerprint, _ = oauth.GenerateFingerprint()
	}

	return &KiroExtractor{
		BaseExtractor: NewBaseExtractor("kiro", browserMgr, config, extractorCfg),
		callbackPort:  9876,
		fingerprint:   fingerprint,
	}
}

// SetCallbackPort sets a custom callback port
func (e *KiroExtractor) SetCallbackPort(port int) {
	e.callbackPort = port
}

// Extract performs the OAuth extraction for Kiro
func (e *KiroExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
	e.Log("info", "Starting Kiro AWS SSO OIDC extraction for %s", cred.Email)

	if err := e.Validate(cred); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	// Step 1: Register OIDC client with AWS
	e.Log("info", "Registering OIDC client with AWS...")
	clientResp, err := e.registerOIDCClient(ctx)
	if err != nil {
		e.Log("error", "Failed to register OIDC client: %v", err)
		return nil, fmt.Errorf("failed to register OIDC client: %w", err)
	}

	e.Log("debug", "Client registered: %s", clientResp.ClientID[:10]+"...")

	// Step 2: Start device authorization
	e.Log("info", "Starting device authorization...")
	deviceResp, err := e.startDeviceAuthorization(ctx, clientResp.ClientID, clientResp.ClientSecret)
	if err != nil {
		e.Log("error", "Failed to start device authorization: %v", err)
		return nil, fmt.Errorf("failed to start device authorization: %w", err)
	}

	e.Log("info", "Device code: %s", deviceResp.UserCode)
	e.Log("info", "Verification URL: %s", deviceResp.VerificationURIComplete)

	// Step 3: Open verification URL in headless browser and auto-authorize
	e.Log("info", "Opening verification URL in headless browser...")
	page, err := e.CreatePage(deviceResp.VerificationURIComplete)
	if err != nil {
		e.Log("error", "Failed to create page: %v", err)
		return nil, fmt.Errorf("failed to create page: %w", err)
	}
	defer page.Close()

	// Wait for page to load
	time.Sleep(3 * time.Second)

	// Step 4: Perform login (detect method: email/password or social auth)
	e.Log("info", "Performing AWS login...")
	if err := e.performAWSLogin(page, cred); err != nil {
		e.Log("error", "Failed to perform AWS login: %v", err)
		return nil, fmt.Errorf("failed to perform AWS login: %w", err)
	}

	// Step 5: Wait for authorization to complete
	e.Log("info", "Waiting for authorization to complete...")
	
	// Give some time for all redirects and screens to appear
	time.Sleep(3 * time.Second)
	
	// Try to handle any remaining authorization screens
	maxRetries := 3
	for i := 0; i < maxRetries; i++ {
		// Check if we're done
		if success, _ := browser.DetectAWSSuccessScreen(page); success {
			e.Log("info", "Authorization completed successfully")
			break
		}
		
		// Try authorization code screen
		if err := browser.HandleAWSAuthorizationCode(page); err == nil {
			e.Log("info", "Handled authorization code screen")
			time.Sleep(2 * time.Second)
			continue
		}
		
		// Try permission grant screen
		if err := browser.HandleAWSPermissionGrant(page); err == nil {
			e.Log("info", "Handled permission grant screen")
			time.Sleep(2 * time.Second)
			continue
		}
		
		// Try general authorize device
		if err := browser.AuthorizeDevice(page, "", e.config.Selectors); err == nil {
			e.Log("info", "Handled general authorization")
			time.Sleep(2 * time.Second)
			continue
		}
		
		// Wait a bit before retry
		time.Sleep(2 * time.Second)
	}

	// Step 6: Poll for tokens
	e.Log("info", "Polling for tokens...")
	tokenResp, err := e.pollForToken(ctx, clientResp, deviceResp)
	if err != nil {
		e.Log("error", "Failed to poll for token: %v", err)
		return nil, fmt.Errorf("failed to poll for token: %w", err)
	}

	// Step 7: Get profile ARN
	e.Log("info", "Getting profile information...")
	profileArn, err := e.getProfileArn(ctx, tokenResp.AccessToken)
	if err != nil {
		e.Log("warn", "Failed to get profile ARN: %v", err)
		profileArn = "" // Continue without profile ARN
	}

	// Step 8: Create token
	token, err := e.createToken(tokenResp, profileArn, cred.Email)
	if err != nil {
		e.Log("error", "Failed to create token: %v", err)
		return nil, fmt.Errorf("failed to create token: %w", err)
	}

	e.Log("info", "Extraction completed successfully")
	return token, nil
}

// setOIDCHeaders sets AWS SDK headers for OIDC requests
func (e *KiroExtractor) setOIDCHeaders(req *http.Request) {
	fp := e.fingerprint
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-amz-user-agent", fmt.Sprintf("aws-sdk-js/%s KiroIDE", fp.OIDCSDKVersion))
	req.Header.Set("User-Agent", fmt.Sprintf(
		"aws-sdk-js/%s ua/2.1 os/%s#%s lang/js md/nodejs#%s api/%s#%s m/E KiroIDE",
		fp.OIDCSDKVersion, fp.OSType, fp.OSVersion, fp.NodeVersion, "sso-oidc", fp.OIDCSDKVersion))
	req.Header.Set("amz-sdk-invocation-id", uuid.New().String())
	req.Header.Set("amz-sdk-request", "attempt=1; max=4")
}

// registerOIDCClient registers a new OIDC client with AWS
func (e *KiroExtractor) registerOIDCClient(ctx context.Context) (*RegisterClientResponse, error) {
	endpoint := "https://oidc.us-east-1.amazonaws.com"
	
	payload := map[string]interface{}{
		"clientName": "Kiro IDE",
		"clientType": "public",
		"scopes": []string{
			"codewhisperer:completions",
			"codewhisperer:analysis",
			"codewhisperer:conversations",
			"codewhisperer:transformations",
			"codewhisperer:taskassist",
		},
		"grantTypes": []string{
			"urn:ietf:params:oauth:grant-type:device_code",
			"refresh_token",
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/client/register", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}

	// Set AWS SDK headers
	e.setOIDCHeaders(req)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("register client failed: status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result RegisterClientResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	return &result, nil
}

// startDeviceAuthorization starts the device authorization flow
func (e *KiroExtractor) startDeviceAuthorization(ctx context.Context, clientID, clientSecret string) (*StartDeviceAuthResponse, error) {
	endpoint := "https://oidc.us-east-1.amazonaws.com"
	
	payload := map[string]string{
		"clientId":     clientID,
		"clientSecret": clientSecret,
		"startUrl":     "https://view.awsapps.com/start",
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/device_authorization", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}

	// Use AWS SDK headers
	e.setOIDCHeaders(req)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("start device auth failed: status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result StartDeviceAuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	return &result, nil
}

// performAWSLogin performs AWS Builder ID login
func (e *KiroExtractor) performAWSLogin(page *rod.Page, cred *models.Credential) error {
	currentURL := page.MustInfo().URL
	e.Log("debug", "Current URL: %s", currentURL)

	// Wait for page to stabilize
	time.Sleep(2 * time.Second)

	// Check if already authorized (rare case)
	if strings.Contains(currentURL, "success") || strings.Contains(currentURL, "authorized") {
		e.Log("info", "Already authorized, skipping login")
		return nil
	}

	// Detect available login methods
	loginMethod := e.detectLoginMethod(page)
	e.Log("info", "Detected login method: %s", loginMethod)

	// Try social login first (more reliable)
	if loginMethod == "google" {
		e.Log("info", "Attempting Google social login...")
		if err := e.performGoogleSocialLogin(page, cred); err != nil {
			e.Log("warn", "Google social login failed: %v, falling back to email/password", err)
			// Fallback to email/password
			return e.performEmailPasswordLogin(page, cred)
		}
		return nil
	}

	// Fallback to email/password login
	e.Log("info", "Using email/password login...")
	return e.performEmailPasswordLogin(page, cred)
}

// detectLoginMethod detects available login methods on the page
func (e *KiroExtractor) detectLoginMethod(page *rod.Page) string {
	// Check for Google button
	googleSelectors := []string{
		"#signup-with-button-Google",
		"button[data-testid='test-signup-with-button-Google']",
		"button.social-login-button:contains('Google')",
	}
	
	for _, selector := range googleSelectors {
		if elem, _ := page.Element(selector); elem != nil {
			return "google"
		}
	}

	// Check for GitHub button
	githubSelectors := []string{
		"#signup-with-button-GitHub",
		"button[data-testid='test-signup-with-button-GitHub']",
	}
	
	for _, selector := range githubSelectors {
		if elem, _ := page.Element(selector); elem != nil {
			return "github"
		}
	}

	// Default to email/password
	return "email"
}

// performGoogleSocialLogin performs login via Google social button
func (e *KiroExtractor) performGoogleSocialLogin(page *rod.Page, cred *models.Credential) error {
	e.Log("info", "Clicking Google login button...")
	
	// Click Google button
	googleSelectors := []string{
		"#signup-with-button-Google",
		"button[data-testid='test-signup-with-button-Google']",
	}
	
	var clicked bool
	for _, selector := range googleSelectors {
		elem, err := page.Timeout(5 * time.Second).Element(selector)
		if err == nil && elem != nil {
			if err := elem.Click(proto.InputMouseButtonLeft, 1); err == nil {
				clicked = true
				break
			}
		}
	}
	
	if !clicked {
		return fmt.Errorf("failed to click Google button")
	}

	// Wait for Google login page
	e.Log("info", "Waiting for Google login page...")
	time.Sleep(3 * time.Second)

	// Use shared Google login function
	e.Log("info", "Performing Google OAuth login...")
	googleLoginSelectors := browser.GoogleLoginSelectors{
		Email:        e.config.Selectors["google_email"],
		EmailNext:    e.config.Selectors["google_email_next"],
		Password:     e.config.Selectors["google_password"],
		PasswordNext: e.config.Selectors["google_password_next"],
	}
	if err := browser.PerformGoogleLogin(page, cred.Email, cred.Password, googleLoginSelectors); err != nil {
		return fmt.Errorf("Google login failed: %w", err)
	}

	e.Log("info", "Google login successful, handling AWS authorization flow...")
	
	// Wait for redirect to AWS
	time.Sleep(3 * time.Second)
	
	// Handle AWS authorization code verification
	e.Log("info", "Handling AWS authorization code...")
	if err := browser.HandleAWSAuthorizationCode(page); err != nil {
		e.Log("warn", "AWS authorization code handling: %v", err)
		// Continue anyway, might not be needed
	}
	
	// Wait for next screen
	time.Sleep(2 * time.Second)
	
	// Handle AWS permission grant
	e.Log("info", "Handling AWS permission grant...")
	if err := browser.HandleAWSPermissionGrant(page); err != nil {
		e.Log("warn", "AWS permission grant handling: %v", err)
		// Continue anyway, might not be needed
	}
	
	// Wait for success screen
	time.Sleep(2 * time.Second)
	
	// Detect success screen
	e.Log("info", "Checking for success screen...")
	if success, err := browser.DetectAWSSuccessScreen(page); err != nil {
		e.Log("warn", "Failed to detect success screen: %v", err)
	} else if success {
		e.Log("info", "AWS authorization completed successfully!")
	} else {
		e.Log("warn", "Success screen not detected, but continuing...")
	}

	e.Log("info", "Google social login flow completed")
	return nil
}

// performEmailPasswordLogin performs traditional email/password login
func (e *KiroExtractor) performEmailPasswordLogin(page *rod.Page, cred *models.Credential) error {
	// Detect login form
	e.Log("info", "Detecting login form...")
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

	// Wait for authentication
	e.Log("info", "Waiting for authentication...")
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

// pollForToken polls for the access token
func (e *KiroExtractor) pollForToken(ctx context.Context, client *RegisterClientResponse, device *StartDeviceAuthResponse) (*CreateTokenResponse, error) {
	endpoint := "https://oidc.us-east-1.amazonaws.com"
	
	maxAttempts := 180 // 15 minutes with 5s interval
	interval := 5 * time.Second

	for attempt := 0; attempt < maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}

		e.Log("debug", "Poll attempt %d/%d", attempt+1, maxAttempts)

		payload := map[string]string{
			"clientId":     client.ClientID,
			"clientSecret": client.ClientSecret,
			"grantType":    "urn:ietf:params:oauth:grant-type:device_code",
			"deviceCode":   device.DeviceCode,
		}

		body, err := json.Marshal(payload)
		if err != nil {
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/token", strings.NewReader(string(body)))
		if err != nil {
			continue
		}

		// Use AWS SDK headers
		e.setOIDCHeaders(req)

		httpClient := &http.Client{Timeout: 30 * time.Second}
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var result map[string]interface{}
		if err := json.Unmarshal(bodyBytes, &result); err != nil {
			continue
		}

		// Check for errors
		if errorCode, ok := result["error"].(string); ok {
			switch errorCode {
			case "authorization_pending":
				continue
			case "slow_down":
				interval = interval + 5*time.Second
				continue
			default:
				return nil, fmt.Errorf("authorization error: %s", errorCode)
			}
		}

		// Check if we got tokens
		if accessToken, ok := result["accessToken"].(string); ok && accessToken != "" {
			var tokenResp CreateTokenResponse
			if err := json.Unmarshal(bodyBytes, &tokenResp); err != nil {
				return nil, err
			}
			return &tokenResp, nil
		}
	}

	return nil, fmt.Errorf("polling timeout after %d attempts", maxAttempts)
}

// getProfileArn gets the profile ARN from Kiro API
func (e *KiroExtractor) getProfileArn(ctx context.Context, accessToken string) (string, error) {
	// This would call Kiro's profile API, but for now we'll skip it
	// as it's not critical for authentication
	return "", nil
}

// createToken creates the final token structure
func (e *KiroExtractor) createToken(tokenResp *CreateTokenResponse, profileArn, email string) (*models.Token, error) {
	tokenData := make(map[string]interface{})
	tokenData["type"] = "kiro"
	tokenData["access_token"] = tokenResp.AccessToken
	if tokenResp.RefreshToken != "" {
		tokenData["refresh_token"] = tokenResp.RefreshToken
	}
	tokenData["token_type"] = tokenResp.TokenType
	tokenData["expires_in"] = tokenResp.ExpiresIn
	if profileArn != "" {
		tokenData["profile_arn"] = profileArn
	}

	// Add fingerprint info
	tokenData["machine_id"] = e.fingerprint.MachineID
	tokenData["kiro_version"] = e.fingerprint.KiroVersion

	jsonData, err := json.Marshal(tokenData)
	if err != nil {
		return nil, err
	}

	return &models.Token{
		Provider:  "kiro",
		Email:     email,
		Data:      tokenData,
		RawJSON:   jsonData,
		CreatedAt: time.Now(),
	}, nil
}

// RegisterClientResponse from AWS SSO OIDC
type RegisterClientResponse struct {
	ClientID              string `json:"clientId"`
	ClientSecret          string `json:"clientSecret"`
	ClientIDIssuedAt      int64  `json:"clientIdIssuedAt"`
	ClientSecretExpiresAt int64  `json:"clientSecretExpiresAt"`
}

// StartDeviceAuthResponse from AWS SSO OIDC
type StartDeviceAuthResponse struct {
	DeviceCode              string `json:"deviceCode"`
	UserCode                string `json:"userCode"`
	VerificationURI         string `json:"verificationUri"`
	VerificationURIComplete string `json:"verificationUriComplete"`
	ExpiresIn               int    `json:"expiresIn"`
	Interval                int    `json:"interval"`
}

// CreateTokenResponse from AWS SSO OIDC
type CreateTokenResponse struct {
	AccessToken  string `json:"accessToken"`
	TokenType    string `json:"tokenType"`
	ExpiresIn    int    `json:"expiresIn"`
	RefreshToken string `json:"refreshToken"`
}
