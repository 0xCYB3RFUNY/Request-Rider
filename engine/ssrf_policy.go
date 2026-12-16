package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

const (
	ssrfPolicyEnv     = "RR_SSRF_POLICY"
	ssrfAllowCIDRsEnv = "RR_SSRF_ALLOW_CIDRS"
	ssrfAllowHostsEnv = "RR_SSRF_ALLOW_HOSTS"

	ssrfModeAllow              = "allow"
	ssrfModeBlockCloudMetadata = "block_cloud_metadata"
	ssrfModeBlockPrivate       = "block_private"
)

// errSSRFBlocked is returned when an outbound connection violates the active
// SSRF network policy configured via RR_SSRF_POLICY.
var errSSRFBlocked = errors.New("SSRF_POLICY_BLOCKED")

var (
	cloudMetadataIPs = []net.IP{
		net.ParseIP("169.254.169.254"), // AWS, GCP, Azure, DigitalOcean IMDS
		net.ParseIP("169.254.170.2"),   // AWS ECS task metadata
		net.ParseIP("100.100.100.200"), // Alibaba Cloud metadata
		net.ParseIP("fd00:ec2::254"),   // AWS IMDSv2 IPv6
	}
	cloudMetadataHosts = map[string]bool{
		"metadata.google.internal": true,
		"metadata.goog":            true,
		"metadata":                 true,
		"instance-data":            true,
		"instance-data.ec2.internal": true,
	}
	privateCIDRs = mustParseCIDRs(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	)
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	parsed := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			panic("invalid built-in CIDR " + raw + ": " + err.Error())
		}
		parsed = append(parsed, network)
	}
	return parsed
}

// ssrfPolicy governs which resolved IP addresses and hostnames the engine may
// connect to. Default mode is "allow" to preserve full pentesting capability
// and local QA fixtures; operators can tighten it to "block_cloud_metadata" or
// "block_private" with explicit CIDRs/host allowlists.
type ssrfPolicy struct {
	Mode       string
	AllowCIDRs []*net.IPNet
	AllowHosts []string
}

func loadSSRFPolicy() ssrfPolicy {
	rawMode := strings.ToLower(strings.TrimSpace(os.Getenv(ssrfPolicyEnv)))
	mode := ssrfModeAllow
	switch rawMode {
	case "", ssrfModeAllow, "off", "disabled":
		mode = ssrfModeAllow
	case ssrfModeBlockCloudMetadata, "cloud_metadata", "metadata":
		mode = ssrfModeBlockCloudMetadata
	case ssrfModeBlockPrivate, "private", "strict":
		mode = ssrfModeBlockPrivate
	default:
		// Unknown values fail safe to blocking cloud metadata rather than silently
		// weakening a typoed restriction.
		mode = ssrfModeBlockCloudMetadata
	}

	var allowCIDRs []*net.IPNet
	for _, item := range strings.Split(os.Getenv(ssrfAllowCIDRsEnv), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if _, network, err := net.ParseCIDR(item); err == nil {
				allowCIDRs = append(allowCIDRs, network)
			}
			continue
		}
		if ip := normalizePolicyIP(net.ParseIP(item)); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			allowCIDRs = append(allowCIDRs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}

	var allowHosts []string
	for _, item := range strings.Split(os.Getenv(ssrfAllowHostsEnv), ",") {
		item = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), "."))
		if item != "" {
			allowHosts = append(allowHosts, item)
		}
	}

	return ssrfPolicy{
		Mode:       mode,
		AllowCIDRs: allowCIDRs,
		AllowHosts: allowHosts,
	}
}

func normalizePolicyIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

func (p ssrfPolicy) hostExplicitlyAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, allowed := range p.AllowHosts {
		if allowed == h {
			return true
		}
		if strings.HasPrefix(allowed, "*.") {
			suffix := allowed[1:] // ".example.internal"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func (p ssrfPolicy) ipExplicitlyAllowed(ip net.IP) bool {
	norm := normalizePolicyIP(ip)
	if norm == nil {
		return false
	}
	for _, network := range p.AllowCIDRs {
		if network.Contains(norm) {
			return true
		}
	}
	return false
}

// checkHost validates a target hostname before dialing (for well-known cloud
// metadata DNS names and literal IP addresses).
func (p ssrfPolicy) checkHost(host string) error {
	if p.Mode == ssrfModeAllow {
		return nil
	}
	clean := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if clean == "" {
		return nil
	}
	if p.hostExplicitlyAllowed(clean) {
		return nil
	}
	if ip := net.ParseIP(clean); ip != nil {
		return p.checkIP(clean, ip)
	}
	if cloudMetadataHosts[clean] {
		return fmt.Errorf("%w: cloud metadata host %q blocked by %s=%s", errSSRFBlocked, clean, ssrfPolicyEnv, p.Mode)
	}
	if p.Mode == ssrfModeBlockPrivate && (clean == "localhost" || strings.HasSuffix(clean, ".localhost")) {
		return fmt.Errorf("%w: loopback host %q blocked by %s=%s", errSSRFBlocked, clean, ssrfPolicyEnv, p.Mode)
	}
	return nil
}

// checkIP validates a resolved IP right before TCP DialContext, closing DNS
// rebinding and IPv4-mapped IPv6 bypasses.
func (p ssrfPolicy) checkIP(host string, ip net.IP) error {
	if p.Mode == ssrfModeAllow {
		return nil
	}
	if p.hostExplicitlyAllowed(host) {
		return nil
	}
	norm := normalizePolicyIP(ip)
	if norm == nil {
		return fmt.Errorf("%w: unparseable destination IP for host %q", errSSRFBlocked, host)
	}
	if p.ipExplicitlyAllowed(norm) {
		return nil
	}
	for _, blocked := range cloudMetadataIPs {
		if norm.Equal(blocked) {
			return fmt.Errorf("%w: cloud metadata IP %s (host %q) blocked by %s=%s",
				errSSRFBlocked, norm.String(), host, ssrfPolicyEnv, p.Mode)
		}
	}
	if p.Mode == ssrfModeBlockPrivate {
		if norm.IsLoopback() || norm.IsPrivate() || norm.IsLinkLocalUnicast() ||
			norm.IsLinkLocalMulticast() || norm.IsMulticast() || norm.IsUnspecified() {
			return fmt.Errorf("%w: non-public IP %s (host %q) blocked by %s=%s",
				errSSRFBlocked, norm.String(), host, ssrfPolicyEnv, p.Mode)
		}
		for _, network := range privateCIDRs {
			if network.Contains(norm) {
				return fmt.Errorf("%w: restricted IP %s (host %q, CIDR %s) blocked by %s=%s",
					errSSRFBlocked, norm.String(), host, network.String(), ssrfPolicyEnv, p.Mode)
			}
		}
	}
	return nil
}

func (p ssrfPolicy) describe() map[string]interface{} {
	cidrs := make([]string, 0, len(p.AllowCIDRs))
	for _, network := range p.AllowCIDRs {
		cidrs = append(cidrs, network.String())
	}
	return map[string]interface{}{
		"mode":        p.Mode,
		"allow_cidrs": cidrs,
		"allow_hosts": p.AllowHosts,
		"overrides":   []string{ssrfPolicyEnv, ssrfAllowCIDRsEnv, ssrfAllowHostsEnv},
	}
}
