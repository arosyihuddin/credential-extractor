package oauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/google/uuid"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// FingerprintData holds machine fingerprint data for Kiro
type FingerprintData struct {
	MachineID           string `json:"machine_id"`
	KiroHash            string `json:"kiro_hash"`
	KiroVersion         string `json:"kiro_version"`
	OIDCSDKVersion      string `json:"oidc_sdk_version"`
	RuntimeSDKVersion   string `json:"runtime_sdk_version"`
	StreamingSDKVersion string `json:"streaming_sdk_version"`
	OSType              string `json:"os_type"`
	OSVersion           string `json:"os_version"`
	NodeVersion         string `json:"node_version"`
	CreatedAt           string `json:"created_at"`
}

var (
	// SDK versions from CLIProxyAPIPlus
	oidcSDKVersions = []string{
		"3.980.0", "3.975.0", "3.972.0", "3.808.0",
		"3.738.0", "3.737.0", "3.736.0", "3.735.0",
	}
	runtimeSDKVersions   = []string{"1.0.0"}
	streamingSDKVersions = []string{"1.0.27"}

	// Kiro IDE versions
	kiroVersions = []string{
		"0.10.32", "0.10.16", "0.10.10",
		"0.9.47", "0.9.40", "0.9.2",
		"0.8.206", "0.8.140", "0.8.135", "0.8.86",
	}

	// OS versions
	osVersions = map[string][]string{
		"darwin":  {"25.2.0", "25.1.0", "25.0.0", "24.5.0", "24.4.0", "24.3.0"},
		"windows": {"10.0.26200", "10.0.26100", "10.0.22631", "10.0.22621", "10.0.19045"},
		"linux":   {"6.12.0", "6.11.0", "6.8.0", "6.6.0", "6.5.0", "6.1.0"},
	}

	// Node versions
	nodeVersions = []string{
		"22.21.1", "22.21.0", "22.20.0", "22.19.0", "22.18.0",
		"20.18.0", "20.17.0", "20.16.0",
	}
)

// GenerateFingerprint generates a new machine fingerprint for Kiro
func GenerateFingerprint() (*FingerprintData, error) {
	// Seed random with current time
	rng := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))

	// Generate machine ID
	machineID := uuid.New().String()

	// Generate Kiro hash (SHA256 of machine ID)
	hash := sha256.Sum256([]byte(machineID))
	kiroHash := hex.EncodeToString(hash[:])

	// Select random versions
	kiroVersion := kiroVersions[rng.Intn(len(kiroVersions))]
	oidcSDKVersion := oidcSDKVersions[rng.Intn(len(oidcSDKVersions))]
	runtimeSDKVersion := runtimeSDKVersions[0]
	streamingSDKVersion := streamingSDKVersions[0]
	nodeVersion := nodeVersions[rng.Intn(len(nodeVersions))]

	// Detect OS
	osType := runtime.GOOS
	if osType == "darwin" {
		osType = "darwin"
	} else if osType == "windows" {
		osType = "windows"
	} else {
		osType = "linux"
	}

	// Select random OS version
	osVersionList := osVersions[osType]
	osVersion := osVersionList[rng.Intn(len(osVersionList))]

	return &FingerprintData{
		MachineID:           machineID,
		KiroHash:            kiroHash,
		KiroVersion:         kiroVersion,
		OIDCSDKVersion:      oidcSDKVersion,
		RuntimeSDKVersion:   runtimeSDKVersion,
		StreamingSDKVersion: streamingSDKVersion,
		OSType:              osType,
		OSVersion:           osVersion,
		NodeVersion:         nodeVersion,
		CreatedAt:           time.Now().Format(time.RFC3339),
	}, nil
}

// GetOrCreateFingerprint gets cached fingerprint or creates new one
func GetOrCreateFingerprint(cacheDir string) (*FingerprintData, error) {
	// Ensure cache directory exists
	if cacheDir == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("failed to get home directory: %w", err)
		}
		cacheDir = filepath.Join(homeDir, ".credential-extractor", "fingerprints")
	}

	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create cache directory: %w", err)
	}

	fingerprintFile := filepath.Join(cacheDir, "kiro.json")

	// Try to load existing fingerprint
	if data, err := os.ReadFile(fingerprintFile); err == nil {
		var fingerprint FingerprintData
		if err := json.Unmarshal(data, &fingerprint); err == nil {
			utils.GetLogger().Debug("Loaded cached Kiro fingerprint")
			return &fingerprint, nil
		}
		utils.GetLogger().Warn("Failed to parse cached fingerprint, generating new one")
	}

	// Generate new fingerprint
	fingerprint, err := GenerateFingerprint()
	if err != nil {
		return nil, err
	}

	// Save to cache
	data, err := json.MarshalIndent(fingerprint, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal fingerprint: %w", err)
	}

	if err := os.WriteFile(fingerprintFile, data, 0600); err != nil {
		utils.GetLogger().Warnf("Failed to cache fingerprint: %v", err)
		// Continue anyway, fingerprint is still valid
	} else {
		utils.GetLogger().Infof("Cached fingerprint to %s", fingerprintFile)
	}

	return fingerprint, nil
}

// GetFingerprintHeaders returns HTTP headers with fingerprint data
func GetFingerprintHeaders(fp *FingerprintData) map[string]string {
	if fp == nil {
		return nil
	}

	return map[string]string{
		"x-kiro-version":          fp.KiroVersion,
		"x-kiro-hash":             fp.KiroHash,
		"x-oidc-sdk-version":      fp.OIDCSDKVersion,
		"x-runtime-sdk-version":   fp.RuntimeSDKVersion,
		"x-streaming-sdk-version": fp.StreamingSDKVersion,
		"x-os-type":               fp.OSType,
		"x-os-version":            fp.OSVersion,
		"x-node-version":          fp.NodeVersion,
	}
}

// RefreshFingerprint generates a new fingerprint and saves it
func RefreshFingerprint(cacheDir string) (*FingerprintData, error) {
	// Ensure cache directory exists
	if cacheDir == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("failed to get home directory: %w", err)
		}
		cacheDir = filepath.Join(homeDir, ".credential-extractor", "fingerprints")
	}

	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create cache directory: %w", err)
	}

	// Generate new fingerprint
	fingerprint, err := GenerateFingerprint()
	if err != nil {
		return nil, err
	}

	// Save to cache
	fingerprintFile := filepath.Join(cacheDir, "kiro.json")
	data, err := json.MarshalIndent(fingerprint, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal fingerprint: %w", err)
	}

	if err := os.WriteFile(fingerprintFile, data, 0600); err != nil {
		return nil, fmt.Errorf("failed to save fingerprint: %w", err)
	}

	utils.GetLogger().Infof("Refreshed fingerprint to %s", fingerprintFile)
	return fingerprint, nil
}
