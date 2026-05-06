package utils

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/router-for-me/credential-extractor/internal/models"
)

// ValidateCredentialFile validates a credentials file
func ValidateCredentialFile(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Try to parse the line
		_, err := models.ParseCredentialLine(line)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNum, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading file: %w", err)
	}

	return nil
}

// ReadCredentialsFromFile reads credentials from a file
// Supports both old format (provider:email:password) and new format (email:password)
// For new format, provider must be specified separately
func ReadCredentialsFromFile(filePath string) ([]*models.Credential, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	var credentials []*models.Credential
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse the line (old format: provider:email:password)
		cred, err := models.ParseCredentialLine(line)
		if err != nil {
			GetLogger().Warnf("Skipping line %d: %v", lineNum, err)
			continue
		}

		credentials = append(credentials, cred)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}

	return credentials, nil
}

// ReadCredentialsFromFileWithProvider reads credentials from a file with a specified provider
// Supports new format (email:password) where provider is specified separately
// Also supports old format (provider:email:password) for backward compatibility
func ReadCredentialsFromFileWithProvider(filePath string, provider string) ([]*models.Credential, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	var credentials []*models.Credential
	scanner := bufio.NewScanner(file)
	lineNum := 0
	detectedFormat := ""

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Auto-detect format from first non-comment line
		if detectedFormat == "" {
			detectedFormat = models.DetectCredentialFormat(line)
			
			if detectedFormat == "full" {
				GetLogger().Warnf("Detected old format (provider:email:password) in file")
				GetLogger().Warnf("Consider migrating to new format (email:password)")
			} else if detectedFormat == "simple" {
				GetLogger().Debugf("Detected new format (email:password) in file")
			}
		}

		var cred *models.Credential
		var parseErr error

		// Parse based on detected format
		if detectedFormat == "simple" {
			// New format: email:password
			cred, parseErr = models.ParseCredentialLineSimple(line, provider)
		} else if detectedFormat == "full" {
			// Old format: provider:email:password
			cred, parseErr = models.ParseCredentialLine(line)
			
			// Warn if provider doesn't match
			if parseErr == nil && cred.Provider != provider {
				GetLogger().Warnf("Line %d: provider mismatch (file: %s, argument: %s)", 
					lineNum, cred.Provider, provider)
			}
		} else {
			GetLogger().Warnf("Skipping line %d: invalid format", lineNum)
			continue
		}

		if parseErr != nil {
			GetLogger().Warnf("Skipping line %d: %v", lineNum, parseErr)
			continue
		}

		credentials = append(credentials, cred)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}

	if len(credentials) == 0 {
		return nil, fmt.Errorf("no valid credentials found in file")
	}

	return credentials, nil
}
