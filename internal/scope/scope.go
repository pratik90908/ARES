package scope

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Manifest struct {
	Version        int      `yaml:"version" json:"version"`
	Name           string   `yaml:"name" json:"name"`
	AllowedDomains []string `yaml:"allowed_domains" json:"allowed_domains"`
	AllowedIPs     []string `yaml:"allowed_ips" json:"allowed_ips"`
	Exclusions     []string `yaml:"exclusions" json:"exclusions"`
	AllowedPorts   []int    `yaml:"allowed_ports" json:"allowed_ports"`
	AllowedPaths   []string `yaml:"allowed_url_paths" json:"allowed_url_paths"`
	MaxRequestRate int      `yaml:"max_request_rate" json:"max_request_rate"`
	MaxConcurrency int      `yaml:"max_concurrency" json:"max_concurrency"`
	MaxRuntime     string   `yaml:"max_runtime" json:"max_runtime"`
	ExpiresAt      string   `yaml:"expires_at" json:"expires_at"`
}

type Decision struct {
	Allowed           bool `json:"allowed"`
	Reason, Canonical string
}

func Load(file string) (Manifest, error) {
	var m Manifest
	b, err := os.ReadFile(file)
	if err != nil {
		return m, fmt.Errorf("read scope: %w", err)
	}
	if err := yaml.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("parse scope: %w", err)
	}
	return m, m.Validate()
}

func (m Manifest) Validate() error {
	if m.Version != 1 {
		return fmt.Errorf("unsupported scope version %d", m.Version)
	}
	if len(m.AllowedDomains)+len(m.AllowedIPs) == 0 {
		return fmt.Errorf("scope has no allowed targets")
	}
	for _, d := range append(append([]string{}, m.AllowedDomains...), m.Exclusions...) {
		if strings.Contains(d, "*") && !strings.HasPrefix(d, "*.") {
			return fmt.Errorf("invalid wildcard %q", d)
		}
		if strings.Count(d, "*") > 1 {
			return fmt.Errorf("invalid wildcard %q", d)
		}
	}
	for _, v := range m.AllowedIPs {
		if net.ParseIP(v) == nil {
			if _, _, err := net.ParseCIDR(v); err != nil {
				return fmt.Errorf("invalid IP or CIDR %q", v)
			}
		}
	}
	if m.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, m.ExpiresAt); err != nil {
			return fmt.Errorf("expires_at: %w", err)
		}
	}
	return nil
}

func (m Manifest) Check(target string) Decision {
	if m.ExpiresAt != "" {
		t, _ := time.Parse(time.RFC3339, m.ExpiresAt)
		if !t.IsZero() && time.Now().After(t) {
			return Decision{Reason: "engagement scope expired"}
		}
	}
	host, port, urlPath, canonical, err := splitTarget(target)
	if err != nil {
		return Decision{Reason: err.Error()}
	}
	for _, x := range m.Exclusions {
		if matchHost(x, host) || strings.EqualFold(x, canonical) {
			return Decision{Reason: "target matches explicit exclusion", Canonical: canonical}
		}
	}
	allowed := false
	if ip := net.ParseIP(host); ip != nil {
		for _, a := range m.AllowedIPs {
			if ipAllowed(ip, a) {
				allowed = true
				break
			}
		}
	} else {
		for _, d := range m.AllowedDomains {
			if matchHost(d, host) {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return Decision{Reason: "target is outside allowed domains and networks", Canonical: canonical}
	}
	if port > 0 && len(m.AllowedPorts) > 0 && !containsInt(m.AllowedPorts, port) {
		return Decision{Reason: "target port is not allowed", Canonical: canonical}
	}
	if urlPath != "" && len(m.AllowedPaths) > 0 {
		ok := false
		for _, p := range m.AllowedPaths {
			if pathMatch(p, urlPath) {
				ok = true
				break
			}
		}
		if !ok {
			return Decision{Reason: "URL path is outside allowed paths", Canonical: canonical}
		}
	}
	return Decision{Allowed: true, Reason: "target is in scope", Canonical: canonical}
}

func splitTarget(raw string) (string, int, string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, "", "", fmt.Errorf("empty target")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", 0, "", "", fmt.Errorf("invalid URL target")
		}
		p := 0
		if u.Port() != "" {
			p, err = strconv.Atoi(u.Port())
			if err != nil {
				return "", 0, "", "", fmt.Errorf("invalid port")
			}
		}
		h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		u.Host = strings.ToLower(u.Host)
		u.Fragment = ""
		return h, p, u.EscapedPath(), u.String(), nil
	}
	h := strings.ToLower(strings.TrimSuffix(raw, "."))
	if net.ParseIP(h) == nil {
		if strings.ContainsAny(h, "/ \\@") {
			return "", 0, "", "", fmt.Errorf("invalid host target")
		}
		if net.ParseIP(h) == nil && !validDomain(h) {
			return "", 0, "", "", fmt.Errorf("invalid domain target")
		}
	}
	return h, 0, "", h, nil
}
func validDomain(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func matchHost(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		return host != base && strings.HasSuffix(host, "."+base)
	}
	return host == pattern
}
func ipAllowed(ip net.IP, s string) bool {
	if a := net.ParseIP(s); a != nil {
		return a.Equal(ip)
	}
	_, n, e := net.ParseCIDR(s)
	return e == nil && n.Contains(ip)
}
func containsInt(v []int, n int) bool {
	for _, x := range v {
		if x == n {
			return true
		}
	}
	return false
}
func pathMatch(pattern, value string) bool {
	if pattern == value {
		return true
	}
	return strings.HasSuffix(pattern, "*") && strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
}
