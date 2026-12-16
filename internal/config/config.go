package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds runtime settings for talking to an acme-proxy admin listener.
type Config struct {
	BaseURL            string
	Username           string
	Password           string
	MFACode            string
	InsecureSkipVerify bool
}

// LoadFromEnv reads ACME_ESTATE_* variables. Only the base URL is required here;
// credentials are checked by the commands that need them.
func LoadFromEnv() (Config, error) {
	insecure, err := parseBool(os.Getenv("ACME_ESTATE_INSECURE_SKIP_VERIFY"))
	if err != nil {
		return Config{}, fmt.Errorf("ACME_ESTATE_INSECURE_SKIP_VERIFY: %w", err)
	}
	cfg := Config{
		BaseURL:            strings.TrimRight(strings.TrimSpace(os.Getenv("ACME_ESTATE_BASE_URL")), "/"),
		Username:           strings.TrimSpace(os.Getenv("ACME_ESTATE_USERNAME")),
		Password:           os.Getenv("ACME_ESTATE_PASSWORD"),
		MFACode:            strings.TrimSpace(os.Getenv("ACME_ESTATE_MFA_CODE")),
		InsecureSkipVerify: insecure,
	}
	if cfg.BaseURL == "" {
		return Config{}, fmt.Errorf("ACME_ESTATE_BASE_URL is required (admin listener URL)")
	}
	if !strings.HasPrefix(cfg.BaseURL, "http://") && !strings.HasPrefix(cfg.BaseURL, "https://") {
		return Config{}, fmt.Errorf("ACME_ESTATE_BASE_URL must start with http:// or https://")
	}
	return cfg, nil
}

func parseBool(v string) (bool, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return false, nil
	}
	return strconv.ParseBool(strings.ToLower(v))
}
