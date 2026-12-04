package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestConfigHostsIncludeTheSecurityService(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, []byte(`{"credentials":[{"name":"p","hosts":["api.example.com"],
		"yes_security":{"login_url":"https://security.example.com/login"}}]}`), 0o600)
	got, err := configHosts(path, "p")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"api.example.com", "security.example.com"}) {
		t.Fatalf("hosts = %v", got)
	}
}
