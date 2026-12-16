package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSSRFPolicyDefaultAllowsAll(t *testing.T) {
	t.Setenv(ssrfPolicyEnv, "")
	t.Setenv(ssrfAllowCIDRsEnv, "")
	t.Setenv(ssrfAllowHostsEnv, "")

	policy := loadSSRFPolicy()
	if policy.Mode != ssrfModeAllow {
		t.Fatalf("default mode = %q, want %q", policy.Mode, ssrfModeAllow)
	}
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"} {
		if err := policy.checkIP(ip, net.ParseIP(ip)); err != nil {
			t.Fatalf("allow mode unexpectedly blocked %s: %v", ip, err)
		}
	}
}

func TestSSRFPolicyBlockCloudMetadata(t *testing.T) {
	t.Setenv(ssrfPolicyEnv, ssrfModeBlockCloudMetadata)
	t.Setenv(ssrfAllowCIDRsEnv, "")
	t.Setenv(ssrfAllowHostsEnv, "")

	policy := loadSSRFPolicy()
	blocked := []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"fd00:ec2::254",
	}
	for _, raw := range blocked {
		err := policy.checkIP("rebind.evil.test", net.ParseIP(raw))
		if !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("expected %s to be blocked in %s mode, got %v", raw, policy.Mode, err)
		}
	}
	if err := policy.checkHost("metadata.google.internal"); !errors.Is(err, errSSRFBlocked) {
		t.Fatalf("expected metadata.google.internal to be blocked, got %v", err)
	}
	// Ordinary loopback and RFC1918 remain permitted under block_cloud_metadata.
	for _, allowed := range []string{"127.0.0.1", "10.0.0.5", "93.184.216.34"} {
		if err := policy.checkIP(allowed, net.ParseIP(allowed)); err != nil {
			t.Fatalf("block_cloud_metadata unexpectedly blocked %s: %v", allowed, err)
		}
	}
}

func TestSSRFPolicyBlockPrivateWithExplicitAllowlist(t *testing.T) {
	t.Setenv(ssrfPolicyEnv, ssrfModeBlockPrivate)
	t.Setenv(ssrfAllowCIDRsEnv, "10.42.0.0/16,127.0.0.1")
	t.Setenv(ssrfAllowHostsEnv, "*.authorized.lab,staging.internal")

	policy := loadSSRFPolicy()

	mustBlock := []string{
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254",
		"::ffff:192.168.1.10",
		"::1",
		"fc00::1",
		"fe80::1",
		"100.64.0.1",
		"0.0.0.0",
	}
	for _, raw := range mustBlock {
		err := policy.checkIP("unlisted.test", net.ParseIP(raw))
		if !errors.Is(err, errSSRFBlocked) {
			t.Fatalf("expected %s to be blocked in %s mode, got %v", raw, policy.Mode, err)
		}
	}

	// Public IP is allowed.
	if err := policy.checkIP("example.com", net.ParseIP("93.184.216.34")); err != nil {
		t.Fatalf("public IP unexpectedly blocked: %v", err)
	}
	// Explicitly allowlisted CIDRs and hosts bypass the block.
	if err := policy.checkIP("target.internal", net.ParseIP("10.42.1.7")); err != nil {
		t.Fatalf("allowlisted CIDR unexpectedly blocked: %v", err)
	}
	if err := policy.checkIP("127.0.0.1", net.ParseIP("127.0.0.1")); err != nil {
		t.Fatalf("allowlisted loopback IP unexpectedly blocked: %v", err)
	}
	if err := policy.checkIP("api.authorized.lab", net.ParseIP("192.168.50.10")); err != nil {
		t.Fatalf("allowlisted wildcard host unexpectedly blocked: %v", err)
	}
	if err := policy.checkIP("staging.internal", net.ParseIP("172.16.0.5")); err != nil {
		t.Fatalf("allowlisted exact host unexpectedly blocked: %v", err)
	}
}

func TestSSRFPolicyBlocksDNSRebindingAtDialTime(t *testing.T) {
	t.Setenv(ssrfPolicyEnv, ssrfModeBlockCloudMetadata)
	t.Setenv(ssrfAllowCIDRsEnv, "")
	t.Setenv(ssrfAllowHostsEnv, "")

	c := &cachedDirectDialer{
		dialer: &net.Dialer{Timeout: time.Second},
		ttl:    time.Minute,
		// Simulated DNS rebinding: attacker domain resolves to AWS IMDS IP.
		lookupFn: func(ctx context.Context, host string) ([]string, error) {
			return []string{"169.254.169.254"}, nil
		},
		entries:  make(map[string]dnsCacheEntry),
		inflight: make(map[string]*dnsInflight),
	}

	conn, err := c.DialContext(context.Background(), "tcp", "rebind.attacker.example:80")
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, errSSRFBlocked) {
		t.Fatalf("DNS rebinding to 169.254.169.254 was not blocked at dial time: err=%v", err)
	}
}

func TestSSRFPolicyUnknownModeFailsSafeToCloudMetadata(t *testing.T) {
	t.Setenv(ssrfPolicyEnv, "typo_value")
	policy := loadSSRFPolicy()
	if policy.Mode != ssrfModeBlockCloudMetadata {
		t.Fatalf("unknown mode = %q, want fail-safe %q", policy.Mode, ssrfModeBlockCloudMetadata)
	}
}
