package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config représente la configuration de l'application
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Watcher  WatcherConfig  `yaml:"watcher"`
	Database DatabaseConfig `yaml:"database"`
	Slack    SlackConfig    `yaml:"slack"`
	Scanner  ScannerConfig  `yaml:"scanner"`
}

// ServerConfig configuration du serveur HTTP
type ServerConfig struct {
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// WatcherConfig configuration du watcher
type WatcherConfig struct {
	Paths []string `yaml:"paths"`
}

// DatabaseConfig configuration de la base de données
type DatabaseConfig struct {
	Path string `yaml:"path"`
}

// SlackConfig configuration Slack
type SlackConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url"`
	Channel    string `yaml:"channel"`
}

// ScannerConfig configuration du scanner
type ScannerConfig struct {
	EntropyThreshold float64 `yaml:"entropy_threshold"`
	MinLength        int     `yaml:"min_length"`
}

// Load charge la configuration depuis un fichier
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	// Apply defaults
	cfg.applyDefaults()

	// Validate
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// applyDefaults applique les valeurs par défaut
func (c *Config) applyDefaults() {
	if c.Server.Address == "" {
		c.Server.Address = ":8080"
	}
	if c.Database.Path == "" {
		c.Database.Path = "data/alerts.db"
	}
	if c.Scanner.EntropyThreshold == 0 {
		c.Scanner.EntropyThreshold = 4.5
	}
	if c.Scanner.MinLength == 0 {
		c.Scanner.MinLength = 20
	}
}

// validate valide la configuration
func (c *Config) validate() error {
	if len(c.Watcher.Paths) == 0 {
		return fmt.Errorf("no watcher paths configured")
	}

	if c.Slack.Enabled && c.Slack.WebhookURL == "" {
		return fmt.Errorf("slack enabled but no webhook URL provided")
	}

	return nil
}