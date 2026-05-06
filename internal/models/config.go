package models

import "time"

// Config represents the main configuration
type Config struct {
	Browser    BrowserConfig    `yaml:"browser" mapstructure:"browser"`
	Extractors ExtractorsConfig `yaml:"extractors" mapstructure:"extractors"`
	Output     OutputConfig     `yaml:"output" mapstructure:"output"`
	Logging    LoggingConfig    `yaml:"logging" mapstructure:"logging"`
}

// BrowserConfig represents browser-related configuration
type BrowserConfig struct {
	Headless    bool          `yaml:"headless" mapstructure:"headless"`
	Timeout     time.Duration `yaml:"timeout" mapstructure:"timeout"`
	UserDataDir string        `yaml:"user_data_dir" mapstructure:"user_data_dir"`
	NoSandbox   bool          `yaml:"no_sandbox" mapstructure:"no_sandbox"`
	DisableGPU  bool          `yaml:"disable_gpu" mapstructure:"disable_gpu"`
}

// ExtractorsConfig represents extractor-related configuration
type ExtractorsConfig struct {
	RetryAttempts   int           `yaml:"retry_attempts" mapstructure:"retry_attempts"`
	RetryDelay      time.Duration `yaml:"retry_delay" mapstructure:"retry_delay"`
	ConcurrentLimit int           `yaml:"concurrent_limit" mapstructure:"concurrent_limit"`
	DefaultTimeout  time.Duration `yaml:"default_timeout" mapstructure:"default_timeout"`
}

// OutputConfig represents output-related configuration
type OutputConfig struct {
	Directory       string `yaml:"directory" mapstructure:"directory"`
	Format          string `yaml:"format" mapstructure:"format"`
	FilenamePattern string `yaml:"filename_pattern" mapstructure:"filename_pattern"`
}

// LoggingConfig represents logging-related configuration
type LoggingConfig struct {
	Level string `yaml:"level" mapstructure:"level"`
	File  string `yaml:"file" mapstructure:"file"`
}

// ProviderConfig represents provider-specific configuration
type ProviderConfig struct {
	Enabled   bool              `yaml:"enabled"`
	LoginURL  string            `yaml:"login_url"`
	Timeout   time.Duration     `yaml:"timeout"`
	Selectors map[string]string `yaml:"selectors"`
	Custom    map[string]string `yaml:"custom"`
}

// ProvidersConfig represents all provider configurations
type ProvidersConfig struct {
	Providers map[string]ProviderConfig `yaml:"providers"`
}
