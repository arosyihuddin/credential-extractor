package models

import "time"

// Token represents the extracted authentication token
type Token struct {
	Provider  string                 `json:"type"`
	Email     string                 `json:"email,omitempty"`
	Username  string                 `json:"username,omitempty"`
	Data      map[string]interface{} `json:"-"`
	RawJSON   []byte                 `json:"-"`
	CreatedAt time.Time              `json:"-"`
}

// CursorToken represents Cursor-specific token structure
type CursorToken struct {
	Type         string `json:"type"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Timestamp    int64  `json:"timestamp"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	Sub          string `json:"sub,omitempty"`
}

// IFlowToken represents iFlow-specific token structure
type IFlowToken struct {
	Type   string `json:"type"`
	Cookie string `json:"cookie"`
	Email  string `json:"email,omitempty"`
}

// GitLabToken represents GitLab-specific token structure
type GitLabToken struct {
	Type        string `json:"type"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in,omitempty"`
	Scope       string `json:"scope,omitempty"`
	CreatedAt   int64  `json:"created_at,omitempty"`
	Email       string `json:"email,omitempty"`
	Username    string `json:"username,omitempty"`
}

// CodexToken represents Codex-specific token structure
type CodexToken struct {
	Type         string `json:"type"`
	SessionToken string `json:"session_token"`
	AccessToken  string `json:"access_token,omitempty"`
	Email        string `json:"email,omitempty"`
}

// ClaudeToken represents Claude/Anthropic-specific token structure
type ClaudeToken struct {
	Type        string `json:"type"`
	SessionKey  string `json:"session_key"`
	AccessToken string `json:"access_token,omitempty"`
	Email       string `json:"email,omitempty"`
}
