package oauth

import (
	"fmt"
	"net/url"
)

// AuthMode represents the OAuth authentication mode
type AuthMode string

const (
	AuthModeOAuthPKCEPolling  AuthMode = "oauth_pkce_polling"
	AuthModeOAuthPKCECallback AuthMode = "oauth_pkce_callback"
	AuthModeOAuthCallback     AuthMode = "oauth_callback"
	AuthModeOAuthGoogle       AuthMode = "oauth_google"
	AuthModeDirect            AuthMode = "direct"
)

// OAuthConfig holds OAuth configuration for a provider
type OAuthConfig struct {
	AuthMode         AuthMode
	AuthURL          string
	TokenURL         string
	LoginURL         string
	PollURL          string
	ClientID         string
	ClientSecret     string
	RedirectURI      string
	Scopes           []string
	CallbackPort     int
	Timeout          int
	UseCustomTLS     bool
	NeedsCallbackSrv bool
}

// BuildAuthURL builds the OAuth authorization URL with parameters
func BuildAuthURL(baseURL string, params map[string]string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid auth URL: %w", err)
	}

	q := u.Query()
	for key, value := range params {
		q.Set(key, value)
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// ParseCallbackURL parses the OAuth callback URL and extracts parameters
func ParseCallbackURL(callbackURL string) (map[string]string, error) {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return nil, fmt.Errorf("invalid callback URL: %w", err)
	}

	params := make(map[string]string)
	for key, values := range u.Query() {
		if len(values) > 0 {
			params[key] = values[0]
		}
	}

	return params, nil
}

// TokenExchangeRequest represents a token exchange request
type TokenExchangeRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	ClientID     string
	ClientSecret string
	CodeVerifier string
	RefreshToken string
}

// ToFormValues converts the token exchange request to form values
func (r *TokenExchangeRequest) ToFormValues() url.Values {
	values := url.Values{}

	if r.GrantType != "" {
		values.Set("grant_type", r.GrantType)
	}
	if r.Code != "" {
		values.Set("code", r.Code)
	}
	if r.RedirectURI != "" {
		values.Set("redirect_uri", r.RedirectURI)
	}
	if r.ClientID != "" {
		values.Set("client_id", r.ClientID)
	}
	if r.ClientSecret != "" {
		values.Set("client_secret", r.ClientSecret)
	}
	if r.CodeVerifier != "" {
		values.Set("code_verifier", r.CodeVerifier)
	}
	if r.RefreshToken != "" {
		values.Set("refresh_token", r.RefreshToken)
	}

	return values
}

// TokenResponse represents a generic OAuth token response
type TokenResponse struct {
	AccessToken  string                 `json:"access_token"`
	RefreshToken string                 `json:"refresh_token"`
	TokenType    string                 `json:"token_type"`
	ExpiresIn    int                    `json:"expires_in"`
	Scope        string                 `json:"scope"`
	Extra        map[string]interface{} `json:"-"`
}
