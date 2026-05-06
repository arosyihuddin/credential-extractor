package models

import (
	"fmt"
	"strings"
)

// Credential represents input credentials for authentication
type Credential struct {
	Provider string
	Email    string
	Password string
}

// Validate checks if the credential is valid
func (c *Credential) Validate() error {
	if c.Provider == "" {
		return fmt.Errorf("provider is required")
	}
	if c.Email == "" {
		return fmt.Errorf("email is required")
	}
	if c.Password == "" {
		return fmt.Errorf("password is required")
	}
	return nil
}

// ParseCredentialLine parses a line in format "provider:email:password"
// This is the old format, kept for backward compatibility
func ParseCredentialLine(line string) (*Credential, error) {
	parts := strings.SplitN(line, ":", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid format, expected provider:email:password")
	}
	
	cred := &Credential{
		Provider: strings.TrimSpace(parts[0]),
		Email:    strings.TrimSpace(parts[1]),
		Password: strings.TrimSpace(parts[2]),
	}
	
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	
	return cred, nil
}

// ParseCredentialLineSimple parses a line in format "email:password"
// Provider is specified separately as an argument
func ParseCredentialLineSimple(line string, provider string) (*Credential, error) {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid format, expected email:password")
	}
	
	cred := &Credential{
		Provider: provider,
		Email:    strings.TrimSpace(parts[0]),
		Password: strings.TrimSpace(parts[1]),
	}
	
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	
	return cred, nil
}

// DetectCredentialFormat detects the format of a credential line
// Returns "simple" for "email:password" format
// Returns "full" for "provider:email:password" format
// Returns "invalid" for invalid format
func DetectCredentialFormat(line string) string {
	colonCount := strings.Count(line, ":")
	
	if colonCount == 1 {
		return "simple"
	} else if colonCount == 2 {
		return "full"
	}
	
	return "invalid"
}

// String returns a safe string representation (password masked)
func (c *Credential) String() string {
	return fmt.Sprintf("%s:%s:***", c.Provider, c.Email)
}
