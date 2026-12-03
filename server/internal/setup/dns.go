package setup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
)

// CheckDNS verifies the relay and wildcard addresses and resolves the console.
func CheckDNS(ctx context.Context, config Config, expected netip.Addr) error {
	return checkDNS(ctx, config, expected, net.DefaultResolver.LookupNetIP)
}

func checkDNS(ctx context.Context, config Config, expected netip.Addr, resolve func(context.Context, string, string) ([]netip.Addr, error)) error {
	if !expected.IsValid() || expected.Zone() != "" || !expected.IsGlobalUnicast() || expected.IsPrivate() || expected.IsLoopback() || expected.IsLinkLocalUnicast() {
		return errors.New("a valid public expected address is required")
	}
	lookup := func(host string, requireRelay bool) error {
		addresses, err := resolve(ctx, "ip", host)
		if err != nil || len(addresses) == 0 {
			return errors.New("DNS resolution failed for " + host)
		}
		for _, ip := range addresses {
			if !requireRelay || ip.Unmap() == expected.Unmap() {
				return nil
			}
		}
		return errors.New("DNS for " + host + " does not include the expected relay address")
	}
	if config.relayAddress() != config.ConsoleHost {
		if err := lookup(config.ConsoleHost, false); err != nil {
			return err
		}
	}
	if err := lookup(config.relayAddress(), true); err != nil {
		return err
	}
	for range 2 {
		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			return errors.New("DNS probe randomness unavailable")
		}
		if err := lookup("probe-"+hex.EncodeToString(raw)+"."+config.DeviceDomain, true); err != nil {
			return err
		}
	}
	return nil
}
