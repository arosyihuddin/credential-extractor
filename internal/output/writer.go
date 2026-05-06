package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/router-for-me/credential-extractor/internal/models"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// Writer handles writing tokens to files
type Writer struct {
	config *models.OutputConfig
}

// NewWriter creates a new output writer
func NewWriter(config *models.OutputConfig) *Writer {
	return &Writer{
		config: config,
	}
}

// WriteToken writes a token to a file
func (w *Writer) WriteToken(token *models.Token) (string, error) {
	// Generate filename
	filename := w.generateFilename(token)
	filepath := filepath.Join(w.config.Directory, filename)

	// Ensure directory exists
	if err := os.MkdirAll(w.config.Directory, 0755); err != nil {
		return "", fmt.Errorf("failed to create directory: %w", err)
	}

	// Format token data
	var data []byte
	var err error

	if len(token.RawJSON) > 0 {
		// Use raw JSON if available
		data = token.RawJSON
	} else {
		// Marshal token data
		data, err = json.MarshalIndent(token.Data, "", "  ")
		if err != nil {
			return "", fmt.Errorf("failed to marshal token: %w", err)
		}
	}

	// Write to file
	if err := os.WriteFile(filepath, data, 0600); err != nil {
		return "", fmt.Errorf("failed to write file: %w", err)
	}

	utils.GetLogger().Infof("Token written to: %s", filepath)
	return filepath, nil
}

// generateFilename generates a filename based on the pattern
func (w *Writer) generateFilename(token *models.Token) string {
	pattern := w.config.FilenamePattern
	if pattern == "" {
		pattern = "{provider}-{email}.json"
	}

	// Replace placeholders
	filename := pattern
	filename = strings.ReplaceAll(filename, "{provider}", token.Provider)
	filename = strings.ReplaceAll(filename, "{email}", sanitizeFilename(token.Email))
	filename = strings.ReplaceAll(filename, "{username}", sanitizeFilename(token.Username))

	// Ensure .json extension
	if !strings.HasSuffix(filename, ".json") {
		filename += ".json"
	}

	return filename
}

// sanitizeFilename removes invalid characters from filename
func sanitizeFilename(s string) string {
	// Replace invalid characters
	invalid := []string{"/", "\\", ":", "*", "?", "\"", "<", ">", "|", " "}
	result := s

	for _, char := range invalid {
		result = strings.ReplaceAll(result, char, "_")
	}

	// Replace @ with -
	result = strings.ReplaceAll(result, "@", "-")

	return result
}
