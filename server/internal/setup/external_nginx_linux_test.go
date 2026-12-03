package setup

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExternalNGINXRoutes(t *testing.T) {
	binary, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	config := fixtureConfig(t)
	origin := func(label string) uint16 {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s %s %s %s", label, r.URL.RequestURI(), r.Host, r.Header.Get("X-Forwarded-Proto"))
		}))
		t.Cleanup(server.Close)
		return uint16(server.Listener.Addr().(*net.TCPAddr).Port)
	}
	config.WebPort, config.DevicePort = origin("web"), origin("device")
	dir := t.TempDir()
	socket := filepath.Join(dir, "edge.sock")
	settings := fmt.Sprintf(`daemon off;
master_process off;
pid nginx.pid;
events {}
http {
 access_log off;
 client_body_temp_path body;
 proxy_temp_path proxy;
 fastcgi_temp_path fastcgi;
 uwsgi_temp_path uwsgi;
 scgi_temp_path scgi;
 server { listen unix:%s; %s }
}
`, socket, externalNGINX(config))
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "-p", dir, "-c", "nginx.conf", "-e", "stderr")
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); command.Wait() }()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	defer client.CloseIdleConnections()
	for {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("NGINX did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for path, want := range map[string]string{
		"/": "web", "/api/v1/console/session": "web", "/api/v1/devices/status?a=b": "device",
		"/healthz": "", "/healthz/status": "", "/api/v1/frp": "", "/api/v1/frp/test": "",
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s returned %s", path, resp.Status)
			}
			continue
		}
		if resp.StatusCode != 200 || string(body) != strings.Join([]string{want, path, config.ConsoleHost, "https"}, " ") {
			t.Errorf("%s reached the wrong origin or lost request metadata (status %d)", path, resp.StatusCode)
		}
	}
}
