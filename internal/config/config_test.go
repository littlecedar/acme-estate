package config

import "testing"

func setEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, k := range []string{"ACME_ESTATE_BASE_URL", "ACME_ESTATE_USERNAME", "ACME_ESTATE_PASSWORD", "ACME_ESTATE_MFA_CODE", "ACME_ESTATE_INSECURE_SKIP_VERIFY"} {
		t.Setenv(k, kv[k])
	}
}

func TestLoadFromEnv(t *testing.T) {
	setEnv(t, map[string]string{
		"ACME_ESTATE_BASE_URL":             " https://admin.example.com:3001/ ",
		"ACME_ESTATE_USERNAME":             " viewer ",
		"ACME_ESTATE_PASSWORD":             " pw ",
		"ACME_ESTATE_INSECURE_SKIP_VERIFY": "TRUE",
	})
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseURL != "https://admin.example.com:3001" || cfg.Username != "viewer" || cfg.Password != " pw " || !cfg.InsecureSkipVerify {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadFromEnvErrors(t *testing.T) {
	cases := map[string]map[string]string{
		"missing url":   {},
		"no scheme":     {"ACME_ESTATE_BASE_URL": "127.0.0.1:3001"},
		"bad bool flag": {"ACME_ESTATE_BASE_URL": "http://127.0.0.1:3001", "ACME_ESTATE_INSECURE_SKIP_VERIFY": "maybe"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			setEnv(t, env)
			if _, err := LoadFromEnv(); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestCredentialsOptional(t *testing.T) {
	setEnv(t, map[string]string{"ACME_ESTATE_BASE_URL": "http://127.0.0.1:3001"})
	if _, err := LoadFromEnv(); err != nil {
		t.Fatal(err)
	}
}
