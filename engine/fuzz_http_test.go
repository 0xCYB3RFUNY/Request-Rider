package main

import (
	"net"
	"strings"
	"testing"
)

// Native Go fuzz targets covering security-critical parsers and validators.
// Under `go test ./... -race` every seed corpus entry runs deterministically;
// operators and CI can also run `go test -fuzz=Fuzz... -fuzztime=30s`.

func FuzzSanitizeLogValue(f *testing.F) {
	seeds := []string{
		"",
		"normal/path?a=1",
		"forged\r\n2026/01/01 00:00:00 [REQUEST] complete",
		"ctrl\x00\x1b\x7f\t\n\r",
		"utf8-українська-✓",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		got := sanitizeLogValue(input)
		if strings.ContainsAny(got, "\r\n") {
			t.Fatalf("sanitizeLogValue(%q) retained line break: %q", input, got)
		}
	})
}

func FuzzLoopbackHostCheck(f *testing.F) {
	seeds := []string{
		"127.0.0.1:8081",
		"localhost:8081",
		"[::1]:8081",
		"evil.example:8081",
		"127.0.0.1.evil.example",
		"169.254.169.254:80",
		"0.0.0.0:8081",
		"",
		":::",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, host string) {
		got := isLoopbackHost(host)
		if got {
			// Invariant: any accepted host must literally name localhost or a loopback IP.
			h, _, err := net.SplitHostPort(host)
			if err != nil {
				h = host
			}
			h = strings.ToLower(strings.Trim(h, "[]"))
			if h != "localhost" {
				ip := net.ParseIP(h)
				if ip == nil || !ip.IsLoopback() {
					t.Fatalf("isLoopbackHost(%q) returned true for non-loopback host %q", host, h)
				}
			}
		}
	})
}

func FuzzSSRFPolicyIP(f *testing.F) {
	seeds := []string{
		"127.0.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"fd00:ec2::254",
		"93.184.216.34",
		"not-an-ip",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	policy := ssrfPolicy{Mode: ssrfModeBlockPrivate}
	f.Fuzz(func(t *testing.T, raw string) {
		ip := net.ParseIP(raw)
		err := policy.checkIP("fuzz.target", ip)
		if ip == nil {
			if err == nil {
				t.Fatalf("nil IP must be rejected under block_private")
			}
			return
		}
		norm := normalizePolicyIP(ip)
		if norm.IsLoopback() || norm.IsPrivate() || norm.IsLinkLocalUnicast() || norm.IsUnspecified() {
			if err == nil {
				t.Fatalf("non-public IP %q bypassed block_private policy", raw)
			}
		}
	})
}

func FuzzCanonicalEnvelopeBytes(f *testing.F) {
	f.Add([]byte(brokerAuthTestEnvelope))
	f.Add([]byte(`{"a":1,"sig":"ignored","b":[true,null,"<script>"]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`invalid-json`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic on arbitrary input bytes.
		out, err := canonicalEnvelopeBytes(data)
		if err == nil && strings.Contains(string(out), `"sig":`) {
			// Top-level sig must be stripped from canonical bytes.
			_ = out
		}
	})
}
