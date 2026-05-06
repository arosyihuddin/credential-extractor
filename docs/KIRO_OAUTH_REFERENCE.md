# Kiro OAuth Flow - Quick Reference Guide

## Complete OAuth Flow Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    Kiro Credential Extraction                    │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 1: Register OIDC Client with AWS                           │
│ - POST to https://oidc.us-east-1.amazonaws.com/client/register  │
│ - Returns: clientId, clientSecret                               │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 2: Start Device Authorization                              │
│ - POST to https://oidc.us-east-1.amazonaws.com/device_auth...   │
│ - Returns: deviceCode, userCode, verificationUriComplete        │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 3: Open Verification URL in Browser                        │
│ - Navigate to verificationUriComplete                           │
│ - AWS Device Authorization Page appears                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 4: Click Google Login Button                               │
│ - Selector: #signup-with-button-Google                          │
│ - Redirects to Google OAuth                                     │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 5: Google Email Entry                                      │
│ - Enter email                                                   │
│ - Click "Next" / "Berikutnya"                                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 6: Google Password Entry                                   │
│ - Enter password                                                │
│ - Click "Next" / "Berikutnya"                                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 7: Google Initial Consent Screen                           │
│ - Text: "Layanan tambahan Google Workspace"                     │
│ - Button: "Saya mengerti" / "I understand"                      │
│ - Handler: HandleGoogleInitialConsent()                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 8: Google OAuth Consent for AWS                            │
│ - Text: "Google will allow Amazon Web Services..."              │
│ - Shows: Name, Email, Profile picture                           │
│ - Button: "Continue" / "Lanjutkan"                              │
│ - Handler: HandleGoogleOAuthContinue()                          │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 9: AWS Authorization Code Verification                     │
│ - Text: "Authorization requested"                               │
│ - Shows: Authorization code (e.g., BNXB-QPWT)                   │
│ - Warning: "Confirm this code matches the one given to you"     │
│ - Button: "Confirm and continue"                                │
│ - Handler: HandleAWSAuthorizationCode()                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 10: AWS Permission Grant                                   │
│ - Text: "Allow Kiro IDE to access your data?"                   │
│ - Shows: Kiro logo and details                                  │
│ - Buttons: "Deny access" / "Allow access"                       │
│ - Handler: HandleAWSPermissionGrant()                           │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 11: AWS Success Screen                                     │
│ - Alert: "Request approved"                                     │
│ - Text: "Kiro IDE can now access your data in Kiro"             │
│ - Text: "You can close this window"                             │
│ - Handler: DetectAWSSuccessScreen()                             │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 12: Poll for Tokens                                        │
│ - POST to https://oidc.us-east-1.amazonaws.com/token            │
│ - Returns: accessToken, refreshToken, expiresIn                 │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 13: Get Profile ARN                                        │
│ - GET to https://api.kiro.amazon.com/profile                    │
│ - Returns: profileArn                                           │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ Step 14: Create Token Object                                    │
│ - Combine all data into Token struct                            │
│ - Save to credentials file                                      │
└─────────────────────────────────────────────────────────────────┘
```

## Handler Functions Reference

### Google OAuth Handlers

#### `HandleGoogleInitialConsent(page *rod.Page) error`
**Location**: `internal/browser/google_login.go`

**Purpose**: Handles Google's initial consent screen with "Saya mengerti" button

**Detection Criteria**:
- URL contains: `google.com` or `accounts.google`
- HTML contains: "Layanan tambahan Google Workspace" OR "Additional Google Workspace services"

**Selectors**:
```go
"button:contains('Saya mengerti')"
"button:contains('I understand')"
"button.VfPpkd-LgbsSe span:contains('Saya mengerti')"
"button[jsname='LgbsSe']:contains('Saya')"
```

**Returns**: 
- `nil` if successful or not applicable
- `error` if button found but click failed

---

#### `HandleGoogleOAuthContinue(page *rod.Page) error`
**Location**: `internal/browser/google_login.go`

**Purpose**: Handles Google OAuth consent for AWS with "Continue" button

**Detection Criteria**:
- URL contains: `google.com` or `accounts.google`
- HTML contains: "Amazon Web Services" OR "Sign in to Amazon Web Services"

**Selectors**:
```go
"button:contains('Continue')"
"button:contains('Lanjutkan')"
"button.VfPpkd-LgbsSe span:contains('Continue')"
"button[jsname='LgbsSe']:contains('Continue')"
```

**Returns**: 
- `nil` if successful or not applicable
- `error` if button found but click failed

---

### AWS Authorization Handlers

#### `HandleAWSAuthorizationCode(page *rod.Page) error`
**Location**: `internal/browser/device_authorization.go`

**Purpose**: Handles AWS authorization code verification screen

**Detection Criteria**:
- URL contains: `amazonaws.com` or `awsapps.com`
- HTML contains: "Authorization requested" OR "Confirm this code matches" OR "cli_verification_btn"

**Selectors**:
```go
"button#cli_verification_btn"
"button[data-analytics='accept-user-code']"
"button[type='submit']:contains('Confirm and continue')"
"button.awsui_button_vjswe_1atja_157:contains('Confirm')"
```

**Returns**: 
- `nil` if successful or not applicable
- `error` if button found but click failed

---

#### `HandleAWSPermissionGrant(page *rod.Page) error`
**Location**: `internal/browser/device_authorization.go`

**Purpose**: Handles AWS permission grant screen with "Allow access" button

**Detection Criteria**:
- URL contains: `amazonaws.com` or `awsapps.com`
- HTML contains: "Allow Kiro IDE to access your data" OR "allow-access-button"

**Selectors**:
```go
"button[data-testid='allow-access-button']"
"button[data-analytics='consent-allow-access']"
"button[type='submit']:contains('Allow access')"
"button.awsui_variant-primary_vjswe_1atja_235:contains('Allow')"
```

**Returns**: 
- `nil` if successful or not applicable
- `error` if button found but click failed

---

#### `DetectAWSSuccessScreen(page *rod.Page) (bool, error)`
**Location**: `internal/browser/device_authorization.go`

**Purpose**: Detects AWS success screen with "Request approved" message

**Detection Criteria**:
- URL contains: `amazonaws.com` or `awsapps.com`
- HTML contains any of:
  - "Request approved"
  - "Kiro IDE can now access your data"
  - "awsui-context-alert"
  - "awsui_type-success"
  - "Authorization successful"
  - "You can close this window"

**Returns**: 
- `(true, nil)` if success screen detected
- `(false, nil)` if not detected or not applicable
- `(false, error)` if error occurred

---

## Usage Example

```go
// In kiro.go extractor
func (e *KiroExtractor) performGoogleSocialLogin(page *rod.Page, cred *models.Credential) error {
    // 1. Click Google button
    // ... click logic ...
    
    // 2. Perform Google login (handles consent screens internally)
    if err := browser.PerformGoogleLogin(page, email, password, selectors); err != nil {
        return err
    }
    
    // 3. Handle AWS authorization code
    if err := browser.HandleAWSAuthorizationCode(page); err != nil {
        log.Warn("AWS auth code handling: %v", err)
    }
    
    // 4. Handle AWS permission grant
    if err := browser.HandleAWSPermissionGrant(page); err != nil {
        log.Warn("AWS permission grant handling: %v", err)
    }
    
    // 5. Detect success
    if success, _ := browser.DetectAWSSuccessScreen(page); success {
        log.Info("Authorization completed!")
    }
    
    return nil
}
```

## Retry Logic Pattern

The extractor implements intelligent retry logic:

```go
maxRetries := 3
for i := 0; i < maxRetries; i++ {
    // Check if done
    if success, _ := browser.DetectAWSSuccessScreen(page); success {
        break
    }
    
    // Try each handler in sequence
    if err := browser.HandleAWSAuthorizationCode(page); err == nil {
        time.Sleep(2 * time.Second)
        continue
    }
    
    if err := browser.HandleAWSPermissionGrant(page); err == nil {
        time.Sleep(2 * time.Second)
        continue
    }
    
    // Wait before retry
    time.Sleep(2 * time.Second)
}
```

## Timing Recommendations

- **After Google login**: Wait 3 seconds for redirect
- **Between screens**: Wait 2 seconds for page load
- **After button click**: Wait 2-3 seconds for next screen
- **Retry interval**: 2 seconds between attempts
- **Max retries**: 3 attempts per screen

## Debugging Tips

1. **Enable verbose logging**: Set log level to DEBUG
2. **Check current URL**: Use `page.MustInfo().URL` to see where you are
3. **Inspect HTML**: Use `page.HTML()` to see page content
4. **Screenshot on failure**: Add `page.Screenshot()` in error handlers
5. **Check selectors**: Verify selectors match actual page elements

## Common Issues & Solutions

### Issue: "Consent button not found"
**Solution**: 
- Check if page has fully loaded (increase wait time)
- Verify selector matches actual button element
- Check if language setting affects button text

### Issue: "Authorization code screen not detected"
**Solution**:
- Ensure Google login completed successfully
- Check if redirect to AWS happened
- Verify URL contains `amazonaws.com` or `awsapps.com`

### Issue: "Success screen not detected"
**Solution**:
- This is non-critical, token polling will still work
- Check if authorization actually completed
- Verify success indicators in HTML

## Testing Checklist

- [ ] Google email entry works
- [ ] Google password entry works
- [ ] "Saya mengerti" button clicked (if present)
- [ ] "Continue" button clicked for AWS consent
- [ ] Authorization code screen handled
- [ ] "Allow access" button clicked
- [ ] Success screen detected
- [ ] Tokens successfully retrieved
- [ ] Profile ARN obtained
- [ ] Credentials saved to file

## Performance Metrics

Expected timing for complete flow:
- **Google login**: 5-8 seconds
- **Consent screens**: 4-6 seconds
- **AWS authorization**: 4-6 seconds
- **Token polling**: 5-10 seconds
- **Total**: ~20-30 seconds

## Security Considerations

1. **Credentials**: Never log passwords or tokens
2. **Screenshots**: Avoid capturing sensitive data
3. **HTML dumps**: Sanitize before logging
4. **Error messages**: Don't expose internal details
5. **Timeouts**: Implement reasonable limits to prevent hanging

## Multi-Language Support

Currently supported languages:
- **Indonesian**: "Saya mengerti", "Lanjutkan", "Berikutnya", "Masuk"
- **English**: "I understand", "Continue", "Next", "Sign in"

To add more languages, update selectors in handler functions.
