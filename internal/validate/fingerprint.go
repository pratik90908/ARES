package validate

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
)

// Fingerprint builds a stable dedup key for impact-centric clustering.
// Format: class|host|path_template|param|oracle
func Fingerprint(class, rawURL, param, oracle string) string {
	host, path := hostPath(rawURL)
	path = templatePath(path)
	param = strings.ToLower(strings.TrimSpace(param))
	class = strings.ToLower(strings.TrimSpace(class))
	oracle = strings.ToLower(strings.TrimSpace(oracle))
	raw := strings.Join([]string{class, host, path, param, oracle}, "|")
	sum := sha256.Sum256([]byte(raw))
	return "fp_" + hex.EncodeToString(sum[:12])
}

func hostPath(raw string) (host, path string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// might be bare host
		return strings.ToLower(raw), "/"
	}
	return strings.ToLower(u.Hostname()), u.Path
}

func templatePath(path string) string {
	if path == "" {
		return "/"
	}
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if p == "" {
			continue
		}
		if looksDynamicSeg(p) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func looksDynamicSeg(s string) bool {
	if len(s) == 36 && strings.Count(s, "-") == 4 {
		return true
	}
	if len(s) >= 1 && len(s) <= 18 {
		allNum := true
		for _, c := range s {
			if c < '0' || c > '9' {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	if len(s) >= 16 {
		hexish := true
		for _, c := range strings.ToLower(s) {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-' || c == '_') {
				hexish = false
				break
			}
		}
		if hexish {
			return true
		}
	}
	return false
}
