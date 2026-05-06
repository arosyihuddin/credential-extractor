package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/credential-extractor/internal/utils"
)

// DeviceCodeRequest represents a device code request
type DeviceCodeRequest struct {
	ClientID    string
	Scope       string
	DeviceURL   string
	ExtraParams map[string]string
	Headers     map[string]string
}

// DeviceCodeResponse represents the device code response
type DeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceTokenPollConfig holds configuration for token polling
type DeviceTokenPollConfig struct {
	TokenURL    string
	DeviceCode  string
	ClientID    string
	GrantType   string
	Interval    time.Duration
	MaxAttempts int
	Headers     map[string]string
	ExtraParams map[string]string
}

// RequestDeviceCode requests a device code from the provider
func RequestDeviceCode(ctx context.Context, req *DeviceCodeRequest) (*DeviceCodeResponse, error) {
	utils.GetLogger().Infof("Requesting device code from %s", req.DeviceURL)

	// Build form data
	data := url.Values{}
	data.Set("client_id", req.ClientID)
	if req.Scope != "" {
		data.Set("scope", req.Scope)
	}

	// Add extra params
	for key, value := range req.ExtraParams {
		data.Set(key, value)
	}

	// Create request with anti-detection headers
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.DeviceURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create device code request: %w", err)
	}

	// Set realistic headers to avoid bot detection
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", getRandomUserAgent())
	httpReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	httpReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
	httpReq.Header.Set("Connection", "keep-alive")

	// Add custom headers
	for key, value := range req.Headers {
		httpReq.Header.Set(key, value)
	}

	// Add random delay to mimic human behavior
	randomDelay(500*time.Millisecond, 1500*time.Millisecond)

	// Execute request
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        10,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  false,
			DisableKeepAlives:   false,
			MaxIdleConnsPerHost: 10,
		},
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("device code request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("device code request failed: status %d: %s", resp.StatusCode, string(body))
	}

	// Parse response
	var deviceResp DeviceCodeResponse
	if err := json.NewDecoder(resp.Body).Decode(&deviceResp); err != nil {
		return nil, fmt.Errorf("failed to parse device code response: %w", err)
	}

	utils.GetLogger().Infof("Device code received: %s", deviceResp.UserCode)
	return &deviceResp, nil
}

// PollForDeviceToken polls the token endpoint until authorization is complete
func PollForDeviceToken(ctx context.Context, config *DeviceTokenPollConfig) (map[string]interface{}, error) {
	utils.GetLogger().Info("Starting device token polling...")

	// Set defaults
	if config.GrantType == "" {
		config.GrantType = "urn:ietf:params:oauth:grant-type:device_code"
	}
	if config.Interval == 0 {
		config.Interval = 5 * time.Second
	}
	if config.MaxAttempts == 0 {
		config.MaxAttempts = 180 // 15 minutes with 5s interval
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        10,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  false,
			DisableKeepAlives:   false,
			MaxIdleConnsPerHost: 10,
		},
	}

	for attempt := 0; attempt < config.MaxAttempts; attempt++ {
		// Check context cancellation
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		// Add jitter to interval to avoid detection
		jitter := time.Duration(rand.Int63n(int64(time.Second)))
		time.Sleep(config.Interval + jitter)

		utils.GetLogger().Debugf("Polling attempt %d/%d", attempt+1, config.MaxAttempts)

		// Build form data
		data := url.Values{}
		data.Set("grant_type", config.GrantType)
		data.Set("device_code", config.DeviceCode)
		data.Set("client_id", config.ClientID)

		// Add extra params
		for key, value := range config.ExtraParams {
			data.Set(key, value)
		}

		// Create request with anti-detection headers
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, config.TokenURL, strings.NewReader(data.Encode()))
		if err != nil {
			utils.GetLogger().Warnf("Failed to create poll request: %v", err)
			continue
		}

		// Set realistic headers
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", getRandomUserAgent())
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		req.Header.Set("Connection", "keep-alive")

		// Add custom headers
		for key, value := range config.Headers {
			req.Header.Set(key, value)
		}

		// Execute request
		resp, err := client.Do(req)
		if err != nil {
			utils.GetLogger().Warnf("Poll request failed: %v", err)
			continue
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		// Parse response
		var result map[string]interface{}
		if err := json.Unmarshal(body, &result); err != nil {
			utils.GetLogger().Warnf("Failed to parse poll response: %v", err)
			continue
		}

		// Check for errors
		if errorCode, ok := result["error"].(string); ok {
			switch errorCode {
			case "authorization_pending":
				// Still waiting for user authorization
				utils.GetLogger().Debug("Authorization pending, continuing to poll...")
				continue

			case "slow_down":
				// Provider requests slower polling
				utils.GetLogger().Warn("Provider requested slow down, increasing interval")
				config.Interval = config.Interval + 5*time.Second
				continue

			case "expired_token":
				return nil, fmt.Errorf("device code expired")

			case "access_denied":
				return nil, fmt.Errorf("user denied authorization")

			default:
				return nil, fmt.Errorf("authorization error: %s", errorCode)
			}
		}

		// Check if we got tokens
		if accessToken, ok := result["access_token"].(string); ok && accessToken != "" {
			utils.GetLogger().Info("Device authorization successful!")
			return result, nil
		}

		// Check for alternative success indicators
		if token, ok := result["token"].(string); ok && token != "" {
			utils.GetLogger().Info("Device authorization successful!")
			return result, nil
		}
	}

	return nil, fmt.Errorf("device authorization timeout after %d attempts", config.MaxAttempts)
}

// getRandomUserAgent returns a random realistic user agent
func getRandomUserAgent() string {
	userAgents := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
	}
	return userAgents[rand.Intn(len(userAgents))]
}

// randomDelay adds a random delay to mimic human behavior
func randomDelay(min, max time.Duration) {
	if max <= min {
		time.Sleep(min)
		return
	}
	delay := min + time.Duration(rand.Int63n(int64(max-min)))
	time.Sleep(delay)
}
