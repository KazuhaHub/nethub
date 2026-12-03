package setup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExternalProxyBundle(t *testing.T) {
	config := fixtureConfig(t)
	config.ProxyMode = "external"
	config.WebPort, config.DevicePort = 28080, 28081
	config.RelayHost = "relay.example.com"
	directory, err := Generate(filepath.Join(t.TempDir(), "external"), config)
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(filepath.Join(directory, "docker-compose.yml"))
	if err != nil || bytes.Contains(base, []byte("  caddy:\n")) {
		t.Fatal("bundled TLS owner remains enabled")
	}
	for _, name := range []string{"nethub-web", "nethub-authz", "frps", "postgres", "migrate"} {
		if !bytes.Contains(base, []byte("  "+name+":\n")) {
			t.Fatalf("missing service %s", name)
		}
	}
	raw, err := os.ReadFile(filepath.Join(directory, "docker-compose.override.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var override struct {
		Services map[string]struct {
			Command []string `json:"command"`
			Ports   []struct {
				HostIP    string `json:"host_ip"`
				Published int    `json:"published"`
				Target    int    `json:"target"`
			} `json:"ports"`
		} `json:"services"`
	}
	if err = json.Unmarshal(raw, &override); err != nil {
		t.Fatal(err)
	}
	if _, ok := override.Services["caddy"]; ok {
		t.Fatal("override recreates bundled TLS owner")
	}
	for name, port := range map[string]int{"nethub-web": 28080, "nethub-authz": 28081} {
		s := override.Services[name]
		index := 0
		if name == "nethub-authz" {
			index = 1
		}
		if len(s.Ports) != index+1 || s.Ports[index].HostIP != "127.0.0.1" || s.Ports[index].Published != port {
			t.Fatal("origin published beyond loopback or wrong port")
		}
		if name == "nethub-authz" {
			args := strings.Join(s.Command, " ")
			if !strings.Contains(args, "--relay-addr relay.example.com --relay-server-name console.example.com ") {
				t.Fatal("enrollment relay endpoint and TLS identity not configured independently")
			}
		}
		trusted := ""
		for i, v := range s.Command {
			if v == "--trusted-proxy" {
				trusted = s.Command[i+1]
			}
		}
		if trusted != "172.30.87.1/32" {
			t.Fatal("unexpected external proxy trust")
		}
	}
	sample, err := os.ReadFile(filepath.Join(directory, "external-Caddyfile.example"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"console.example.com", "127.0.0.1:28080", "127.0.0.1:28081", "X-Forwarded-For {remote_host}", "respond @internal 404"} {
		if !strings.Contains(string(sample), value) {
			t.Fatal("external proxy sample lacks required routing/trust")
		}
	}
	nginx, err := os.ReadFile(filepath.Join(directory, "external-nginx.conf.example"))
	if err != nil || !bytes.Equal(nginx, externalNGINX(config)) ||
		!strings.Contains(string(nginx), "proxy_pass http://127.0.0.1:28081;") ||
		!strings.Contains(string(nginx), "proxy_pass http://127.0.0.1:28080;") ||
		strings.Count(string(nginx), "proxy_set_header Host console.example.com;") != 2 {
		t.Fatal("generated NGINX routes do not match the configured origins")
	}
	manifest, err := Load(directory)
	if err != nil || !manifest.Config.externalProxy() {
		t.Fatal("external mode was not persisted")
	}
}

func TestExternalProxyValidationAndTemplateBoundary(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.ProxyMode = "unknown" },
		func(c *Config) { c.WebPort = 18080 },
		func(c *Config) { c.ProxyMode = "external"; c.WebPort = 8443 },
		func(c *Config) { c.ProxyMode = "external"; c.DevicePort = 18080 },
		func(c *Config) { c.ProxyMode = "external"; c.DevicePort = 443 },
	} {
		config := fixtureConfig(t)
		change(&config)
		if Validate(config) == nil {
			t.Fatal("invalid proxy settings accepted")
		}
	}
	for _, input := range []string{"", "\n  caddy:\nchanged", "\n  caddy:\n\n  caddy:\n\nnetworks:\n", "\n  caddy:\n    image: caddy\n  another:\n    image: example\nnetworks:\n"} {
		if _, err := externalBase([]byte(input)); err == nil {
			t.Fatal("changed template boundary accepted")
		}
	}
}

func TestRelayHookPortRejectsServiceCollisions(t *testing.T) {
	config := fixtureConfig(t)
	config.ProxyMode = "external"
	for _, port := range []uint16{80, 443, 7000, 7500, 8443, 18080, 18081} {
		config.RelayHookPort = port
		if err := validateIdentity(config); err == nil {
			t.Errorf("accepted conflicting relay hook port %d", port)
		}
	}
	config.RelayHookPort = 19000
	if err := validateIdentity(config); err != nil {
		t.Fatalf("valid custom relay hook port: %v", err)
	}
}
