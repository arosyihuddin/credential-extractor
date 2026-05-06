package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/router-for-me/credential-extractor/internal/utils"
)

// PollConfig holds configuration for polling
type PollConfig struct {
	MaxAttempts      int
	BaseDelay        time.Duration
	MaxDelay         time.Duration
	BackoffMultiply  float64
	MaxConsecErrors  int
	HTTPClient       *http.Client
}

// DefaultPollConfig returns default polling configuration
func DefaultPollConfig() *PollConfig {
	return &PollConfig{
		MaxAttempts:     150,
		BaseDelay:       1 * time.Second,
		MaxDelay:        10 * time.Second,
		BackoffMultiply: 1.2,
		MaxConsecErrors: 10,
		HTTPClient:      &http.Client{Timeout: 10 * time.Second},
	}
}

// PollForTokens polls an endpoint until tokens are received or timeout
func PollForTokens(ctx context.Context, pollURL string, config *PollConfig) (map[string]interface{}, error) {
	if config == nil {
		config = DefaultPollConfig()
	}

	delay := config.BaseDelay
	consecutiveErrors := 0

	utils.GetLogger().Infof("Starting polling for tokens (max %d attempts)", config.MaxAttempts)

	for attempt := 0; attempt < config.MaxAttempts; attempt++ {
		// Check context cancellation
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}

		utils.GetLogger().Debugf("Poll attempt %d/%d", attempt+1, config.MaxAttempts)

		// Make request
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to create poll request: %w", err)
		}

		resp, err := config.HTTPClient.Do(req)
		if err != nil {
			consecutiveErrors++
			if consecutiveErrors >= config.MaxConsecErrors {
				return nil, fmt.Errorf("too many consecutive poll errors (last: %v)", err)
			}
			delay = minDuration(time.Duration(float64(delay)*config.BackoffMultiply), config.MaxDelay)
			utils.GetLogger().Warnf("Poll request failed: %v (consecutive errors: %d)", err, consecutiveErrors)
			continue
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		// Handle different status codes
		switch resp.StatusCode {
		case http.StatusNotFound:
			// Still waiting for user to authorize
			consecutiveErrors = 0
			delay = config.BaseDelay
			utils.GetLogger().Debug("Waiting for user authorization...")
			continue

		case http.StatusOK:
			// Success - parse response
			var result map[string]interface{}
			if err := json.Unmarshal(body, &result); err != nil {
				return nil, fmt.Errorf("failed to parse poll response: %w", err)
			}

			// Check if we got tokens
			if hasTokens(result) {
				utils.GetLogger().Info("Tokens received successfully")
				return result, nil
			}

			// No tokens yet, continue polling
			consecutiveErrors = 0
			delay = config.BaseDelay
			continue

		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, fmt.Errorf("authorization failed: %s", string(body))

		case http.StatusTooManyRequests:
			// Rate limited - increase delay
			consecutiveErrors = 0
			delay = minDuration(delay*2, config.MaxDelay)
			utils.GetLogger().Warn("Rate limited, increasing delay")
			continue

		default:
			consecutiveErrors++
			if consecutiveErrors >= config.MaxConsecErrors {
				return nil, fmt.Errorf("too many consecutive errors: status %d: %s", resp.StatusCode, string(body))
			}
			delay = minDuration(time.Duration(float64(delay)*config.BackoffMultiply), config.MaxDelay)
			utils.GetLogger().Warnf("Unexpected status %d: %s", resp.StatusCode, string(body))
			continue
		}
	}

	return nil, fmt.Errorf("polling timeout after %d attempts", config.MaxAttempts)
}

// hasTokens checks if the response contains tokens
func hasTokens(result map[string]interface{}) bool {
	// Check for common token field names
	tokenFields := []string{
		"accessToken", "access_token",
		"refreshToken", "refresh_token",
		"token", "auth_token",
	}

	for _, field := range tokenFields {
		if val, ok := result[field]; ok {
			if str, ok := val.(string); ok && str != "" {
				return true
			}
		}
	}

	return false
}

// minDuration returns the minimum of two durations
func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// CalculateBackoff calculates exponential backoff delay
func CalculateBackoff(attempt int, baseDelay, maxDelay time.Duration, multiplier float64) time.Duration {
	delay := float64(baseDelay) * math.Pow(multiplier, float64(attempt))
	if delay > float64(maxDelay) {
		return maxDelay
	}
	return time.Duration(delay)
}
