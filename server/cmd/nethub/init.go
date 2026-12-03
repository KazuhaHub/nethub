package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/KazuhaHub/nethub/server/internal/setup"
)

func runInit(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	directory := flags.String("directory", "nethub-deployment", "New private deployment directory")
	backup := flags.String("backup-directory", "", "New separate backup directory, preferably on protected external storage")
	source := flags.String("source-directory", ".", "NetHub source checkout containing deploy/Dockerfile")
	console := flags.String("console-host", "", "Console DNS hostname outside the device wildcard")
	relay := flags.String("relay-host", "", "Agent TCP relay DNS hostname (defaults to the console hostname)")
	device := flags.String("device-domain", "", "Device DNS base without wildcard")
	subnet := flags.String("network-subnet", "172.30.87.0/24", "Unused private IPv4 /24 for Caddy and the web network")
	proxyMode := flags.String("proxy-mode", "bundled", "bundled Caddy or external host reverse proxy")
	webPort := flags.Uint("web-port", 0, "External proxy loopback web port (default 18080)")
	hookPort := flags.Uint("relay-hook-port", 0, "Host loopback relay hook port (default 9000)")
	devicePort := flags.Uint("device-port", 0, "External proxy loopback device API port (default 18081)")
	anomalyActionLimit := flags.Int("anomaly-action-limit", 3, "Confirmed anomaly batch limit before alarm-only mode (1-1024)")
	expected := flags.String("expected-address", "", "Expected public relay address for DNS preflight")
	skipDNS := flags.Bool("offline", false, "Prepare an offline test bundle; DNS and public readiness remain unverified")
	resume := flags.Bool("resume", false, "Resume only an existing unconfirmed bundle without regenerating secrets")
	var oidcHosts oidcHostFlags
	flags.Var(&oidcHosts, "oidc-private-host", "Allow a private OIDC authority; repeat exact host[:port] values")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "init does not accept positional arguments")
		return 2
	}
	if *webPort > 65535 || *devicePort > 65535 || *hookPort > 65535 {
		fmt.Fprintln(stderr, "Origin and relay hook ports must be valid TCP ports")
		return 2
	}
	if *anomalyActionLimit < 1 || *anomalyActionLimit > 1024 {
		fmt.Fprintln(stderr, "Anomaly action limit must be between 1 and 1024")
		return 2
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "Run init as root on the Linux Docker host to set private service file ownership")
		return 2
	}
	reader := bufio.NewReader(os.Stdin)
	prompt := func(label string, target *string) bool {
		if *target != "" {
			return true
		}
		fmt.Fprint(stderr, label+": ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return false
		}
		*target = strings.TrimSpace(line)
		return *target != ""
	}
	var previous setup.Manifest
	if *resume {
		loaded, err := setup.Load(*directory)
		if err != nil || loaded.ConfirmedAt != nil {
			fmt.Fprintln(stderr, "Resume requires an intact, unconfirmed deployment bundle")
			return 1
		}
		previous = loaded
		if *console != "" && *console != previous.Config.ConsoleHost || *device != "" && *device != previous.Config.DeviceDomain {
			fmt.Fprintln(stderr, "Resume cannot change deployment domains")
			return 2
		}
		*console = previous.Config.ConsoleHost
		*device = previous.Config.DeviceDomain
	}
	if !prompt("Console DNS hostname", console) || !prompt("Device DNS base", device) || !prompt("New protected backup directory", backup) {
		fmt.Fprintln(stderr, "Initialization input is incomplete; no bundle was created")
		return 2
	}
	absSource, err := filepath.Abs(*source)
	if err != nil {
		fmt.Fprintln(stderr, "Invalid source directory")
		return 2
	}
	config := setup.Config{ConsoleHost: *console, DeviceDomain: *device, RelayHost: *relay, SourceDirectory: absSource, NetworkSubnet: *subnet,
		ProxyMode: *proxyMode, WebPort: uint16(*webPort), DevicePort: uint16(*devicePort), RelayHookPort: uint16(*hookPort), AnomalyActionLimit: *anomalyActionLimit, OIDCPrivateHosts: oidcHosts}
	if *resume {
		if *relay != "" && *relay != previous.Config.RelayHost {
			fmt.Fprintln(stderr, "Resume cannot replace the saved relay hostname")
			return 2
		}
		if *hookPort != 0 && uint16(*hookPort) != previous.Config.RelayHookPort {
			fmt.Fprintln(stderr, "Resume cannot replace the saved relay hook port")
			return 2
		}
		if len(oidcHosts) > 0 {
			fmt.Fprintln(stderr, "Resume cannot replace the saved OIDC outbound policy")
			return 2
		}
		config = previous.Config
	}
	if err = setup.Validate(config); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	if !*skipDNS {
		address, err := netip.ParseAddr(*expected)
		if err != nil {
			fmt.Fprintln(stderr, "Provide --expected-address for DNS verification, or use --offline only for isolated preparation")
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err = setup.CheckDNS(ctx, config, address)
		cancel()
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	target, err := filepath.Abs(*directory)
	if err == nil && !*resume {
		target, err = setup.Generate(*directory, config)
	}
	if err != nil {
		fmt.Fprintln(stderr, "Bundle creation failed; no existing files were overwritten. Inspect any partial private output before retrying.")
		return 1
	}
	backupPath, err := filepath.Abs(*backup)
	if err == nil {
		if *resume {
			if _, exists := os.Lstat(backupPath); exists == nil {
				err = setup.VerifyBackup(target, backupPath)
			} else {
				backupPath, err = setup.Backup(target, *backup)
			}
		} else {
			backupPath, err = setup.Backup(target, *backup)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "Secret backup failed. The private unconfirmed bundle is preserved; do not start the stack.")
		return 1
	}
	fmt.Fprintln(stderr, "Every generated secret has a checksum-verified copy in the requested backup directory. This local copy does not prove off-host durability. Preserve it on protected storage; no upstream can recover lost keys.")
	fmt.Fprintln(stderr, "After checking the backup, type: "+setup.BackupPhrase)
	line, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != setup.BackupPhrase {
		fmt.Fprintln(stderr, "Backup acknowledgement missing. The unconfirmed bundle and backup are preserved; do not start the stack.")
		return 1
	}
	if err = setup.Confirm(target, backupPath, setup.BackupPhrase); err != nil {
		fmt.Fprintln(stderr, "Backup confirmation or container file ownership failed; do not start the stack.")
		return 1
	}
	fmt.Fprintln(stdout, "Deployment files prepared. Change into the requested deployment directory, then run:")
	build := "  docker compose build migrate postgres frps backup"
	if config.ProxyMode != "external" {
		build += " caddy"
	}
	fmt.Fprintln(stdout, build)
	fmt.Fprintln(stdout, "  docker compose up -d")
	fmt.Fprintln(stdout, "  docker compose run --rm admin-bootstrap --email YOUR_EMAIL")
	fmt.Fprintln(stdout, "  nethub doctor --directory .")
	if *skipDNS {
		fmt.Fprintln(stdout, "Offline preparation only: verify DNS, public TLS, and external reachability before claiming deployment readiness.")
	}
	if config.ProxyMode == "external" {
		fmt.Fprintln(stdout, "Install the routes from external-Caddyfile.example or external-nginx.conf.example in the existing host HTTPS proxy; it owns console certificates. Origins bind only to loopback and require Docker Engine 28 or newer.")
	}
	fmt.Fprintln(stdout, "Appliance enrollment and automated certificate lifecycle acceptance remain unfinished.")
	return 0
}
