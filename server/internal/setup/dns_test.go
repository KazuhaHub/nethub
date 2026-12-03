package setup

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestSplitRelayDNS(t *testing.T) {
	config := fixtureConfig(t)
	config.RelayHost = "relay.example.test"
	address := netip.MustParseAddr("203.0.113.10")
	console := netip.MustParseAddr("198.51.100.2")
	for _, wrong := range []string{"", "relay", "wildcard", "console-missing"} {
		seen := map[string]bool{}
		resolve := func(_ context.Context, _, host string) ([]netip.Addr, error) {
			seen[host] = true
			switch {
			case host == config.ConsoleHost:
				if wrong == "console-missing" {
					return nil, nil
				}
				return []netip.Addr{console}, nil
			case host == config.RelayHost:
				if wrong == "relay" {
					return []netip.Addr{console}, nil
				}
			case strings.HasSuffix(host, "."+config.DeviceDomain):
				if wrong == "wildcard" {
					return []netip.Addr{console}, nil
				}
			default:
				t.Fatal("unexpected DNS name")
			}
			return []netip.Addr{address}, nil
		}
		err := checkDNS(context.Background(), config, address, resolve)
		if (err != nil) != (wrong != "") || wrong == "" && len(seen) != 4 {
			t.Errorf("case %q: %v, %d distinct names", wrong, err, len(seen))
		}
	}
}
