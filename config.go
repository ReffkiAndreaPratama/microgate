package main

import (
	"encoding/json"
	"os"
)

// Config.
type Config struct {
	Listen string  `json:"listen"`
	Routes []Route `json:"routes"`
	Health string  `json:"health"`
	ReloadIntervalMs int `json:"reload_interval_ms"`
	RateLimitStore string `json:"rate_limit_store"`
	RateLimitDir   string `json:"rate_limit_dir"`
	TLS TLSConfig `json:"tls"`
}

// Route.
type Route struct {
	Name           string `json:"name"`
	Path           string `json:"path"`           // match prefix, e.g. /api
	Upstream       string `json:"upstream"`       // e.g. http://localhost:9000
	StripPrefix    bool   `json:"strip_prefix"`
	Auth           Auth   `json:"auth"`
	RateLimitPerMin int   `json:"rate_limit_per_min"`
	Retry          int    `json:"retry"`
	TimeoutMs      int    `json:"timeout_ms"`
	HealthCheckPath string `json:"health_check_path"`
	HealthCheckIntervalMs int `json:"health_check_interval_ms"`
	Upstreams      []string `json:"upstreams"`
	AddHeaders     map[string]string `json:"add_headers"`
	RemoveHeaders  []string `json:"remove_headers"`
	RewritePath    string `json:"rewrite_path"`
}

// TLSConfig.
type TLSConfig struct {
	Enabled bool `json:"enabled"`
	CertFile string `json:"cert_file"`
	KeyFile string `json:"key_file"`
	ClientCAFile string `json:"client_ca_file"`
	RequireClientCert bool `json:"require_client_cert"`
	MinVersion string `json:"min_version"` // "1.2"|"1.3"
}

// Auth.
type Auth struct {
	Type  string `json:"type"`  // none|bearer|apikey|basic
	Token string `json:"token"` // bearer token or api key
	Key   string `json:"key"`   // header name for apikey
	User  string `json:"user"`
	Pass  string `json:"pass"`
	Secret string `json:"secret"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.Health == "" {
		c.Health = "/health"
	}
	return &c, nil
}

func defaultConfig() *Config {
	return &Config{Listen: "127.0.0.1:8080", Health: "/health"}
}
