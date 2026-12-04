package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	config, err := LoadConfig(writeConfig(t, `{"server_url":"https://seer.example.com/","api_key":" key "}`))
	if err != nil {
		t.Fatal(err)
	}

	if config.ServerURL != "https://seer.example.com" || config.APIKey != "key" || config.BatchSize != 500 {
		t.Fatalf("defaults wrong: %+v", config)
	}
}

func TestConfigRefusesUnsafeSettings(t *testing.T) {
	cases := map[string]string{
		"plain http to a remote server": `{"server_url":"http://seer.example.com","api_key":"k"}`,
		"missing key":                   `{"server_url":"https://seer.example.com"}`,
		"not a url":                     `{"server_url":"seer","api_key":"k"}`,
		"other scheme":                  `{"server_url":"ftp://seer.example.com","api_key":"k"}`,
		"unknown source kind":           `{"server_url":"https://s.example.com","api_key":"k","sources":[{"kind":"firewall","path":"/x"}]}`,
		"relative path":                 `{"server_url":"https://s.example.com","api_key":"k","sources":[{"kind":"web_access","path":"logs/a"}]}`,
		"huge batch":                    `{"server_url":"https://s.example.com","api_key":"k","batch_size":5000}`,
	}

	for name, content := range cases {
		if _, err := LoadConfig(writeConfig(t, content)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPlainHTTPAllowedOnlyForLocalOrWhenExplicit(t *testing.T) {
	for _, content := range []string{
		`{"server_url":"http://127.0.0.1:8000","api_key":"k"}`,
		`{"server_url":"http://localhost:8000","api_key":"k"}`,
		`{"server_url":"http://10.0.0.5:8000","api_key":"k","allow_insecure_http":true}`,
	} {
		if _, err := LoadConfig(writeConfig(t, content)); err != nil {
			t.Errorf("%s: %v", content, err)
		}
	}
}

func TestParseDpkg(t *testing.T) {
	output := "ii \topenssl\t3.0.13-0ubuntu3.4\n" +
		"rc \toldthing\t1.0\n" +
		"ii \tnginx\t1.24.0-2ubuntu7\n" +
		"garbage line\n" +
		"ii \tbroken\t\n"

	packages := parseDpkg(output)

	if len(packages) != 2 || packages[0].Name != "openssl" || packages[1].Version != "1.24.0-2ubuntu7" {
		t.Fatalf("unexpected: %+v", packages)
	}
}

func TestParseRpm(t *testing.T) {
	output := "openssl\t1:3.0.7-27.el9.x86_64\n" +
		"bash\t0:5.1.8-9.el9.x86_64\n" +
		"gpg-pubkey\t0:abc-123.(none)\n"

	packages := parseRpm(output)

	if len(packages) != 2 || packages[1].Version != "5.1.8-9.el9.x86_64" {
		t.Fatalf("unexpected: %+v", packages)
	}
}

func TestParseOSRelease(t *testing.T) {
	release := parseOSRelease("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")

	if release.ID != "ubuntu" || release.Version != "24.04" || !strings.HasPrefix(release.Name, "Ubuntu 24.04") {
		t.Fatalf("unexpected: %+v", release)
	}
}

func TestAutodetectFindsExistingLogsAndIgnoresMissingOnes(t *testing.T) {
	supervisor := &Supervisor{Config: &Config{Sources: []Source{{KindWebAccess, "/does/not/exist.log"}}}}

	if len(supervisor.candidates()) != 1 {
		t.Fatal("explicit sources must be used as given")
	}

	auto := &Supervisor{Config: &Config{}}
	if len(auto.candidates()) < len(autoDetect) {
		t.Fatal("automatic mode should consider the usual log paths")
	}
}
