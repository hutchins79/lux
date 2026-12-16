package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

// Build-time customizable defaults (overridable via Go -ldflags or CLI flags).
var (
	Version            = "0.3.5"
	DefaultServiceName = "lux-agent"
	DefaultDisplayName = "Lux Asset Agent"
)

type AgentConfig struct {
	ServerURL            string `json:"server_url"`
	HostID               string `json:"host_id"`
	AgentToken           string `json:"agent_token"`
	ServiceName          string `json:"service_name"`
	DisplayName          string `json:"display_name"`
	CheckinIntervalSec   int    `json:"checkin_interval_sec"`
	InventoryIntervalSec int    `json:"inventory_interval_sec"`
	InsecureSkipVerify   bool   `json:"insecure_skip_verify,omitempty"`
	AllowInsecureHTTP    bool   `json:"allow_insecure_http,omitempty"`
}

func DefaultConfigPath(serviceName string) string {
	if serviceName == "" {
		serviceName = DefaultServiceName
	}
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, serviceName, "agent.json")
	}
	return filepath.Join("/etc", serviceName, "agent.json")
}

func Load(path string) (*AgentConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg AgentConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.CheckinIntervalSec <= 0 {
		cfg.CheckinIntervalSec = 60
	}
	if cfg.InventoryIntervalSec <= 0 {
		cfg.InventoryIntervalSec = 3600
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = DefaultServiceName
	}
	if cfg.DisplayName == "" {
		cfg.DisplayName = DefaultDisplayName
	}
	return &cfg, nil
}

func Save(path string, cfg *AgentConfig) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	hardenConfigDir(dir)
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}
