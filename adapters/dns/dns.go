// Package dns implements passive DNS resolution without an external binary.
package dns

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/tool"
)

type Adapter struct {
	// Resolver is optional; defaults to the system resolver.
	Resolver *net.Resolver
}

type record struct {
	Host  string   `json:"host"`
	Type  string   `json:"type"`
	Value string   `json:"value"`
	TTL   uint32   `json:"ttl,omitempty"`
	All   []string `json:"all,omitempty"`
}

func (a Adapter) Name() string { return "dns" }
func (a Adapter) Description() string {
	return "Passive DNS resolution (A/AAAA/CNAME/MX/TXT) using the Go resolver"
}
func (a Adapter) Version() string        { return "1" }
func (a Adapter) Capabilities() []string { return []string{"dns.resolution"} }
func (a Adapter) Risk() model.Risk       { return model.RiskPassive }

func (a Adapter) Health(context.Context) tool.Health {
	return tool.Health{Available: true, Version: "stdlib", Path: "native", Message: "in-process Go resolver"}
}

func (a Adapter) Build(target, profile string) (tool.Plan, error) {
	host, err := sanitizeHost(target)
	if err != nil {
		return tool.Plan{}, err
	}
	args := []string{"resolve", host, "-profile", profileOr(profile, "passive")}
	return tool.Plan{
		Binary:        "ares-native://dns",
		Args:          args,
		SanitizedArgs: append([]string(nil), args...),
		Timeout:       30 * time.Second,
	}, nil
}

func (a Adapter) Execute(ctx context.Context, target, profile string) ([]byte, error) {
	host, err := sanitizeHost(target)
	if err != nil {
		return nil, err
	}
	r := a.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	var out []record

	if addrs, err := r.LookupHost(ctx, host); err == nil {
		sort.Strings(addrs)
		for _, addr := range addrs {
			typ := "A"
			if strings.Contains(addr, ":") {
				typ = "AAAA"
			}
			out = append(out, record{Host: host, Type: typ, Value: addr, All: addrs})
		}
	}
	if cname, err := r.LookupCNAME(ctx, host); err == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != "" && cname != host && cname != host+"." {
			out = append(out, record{Host: host, Type: "CNAME", Value: cname})
		}
	}
	if mxs, err := r.LookupMX(ctx, host); err == nil {
		for _, mx := range mxs {
			if mx == nil || mx.Host == "" {
				continue
			}
			out = append(out, record{Host: host, Type: "MX", Value: strings.TrimSuffix(strings.ToLower(mx.Host), ".")})
		}
	}
	if txts, err := r.LookupTXT(ctx, host); err == nil {
		for _, t := range txts {
			// Cap TXT length in evidence; full value still stored but truncated in value field for safety display.
			v := t
			if len(v) > 512 {
				v = v[:512] + "…"
			}
			out = append(out, record{Host: host, Type: "TXT", Value: v})
		}
	}

	var b strings.Builder
	enc := json.NewEncoder(&b)
	for _, rec := range out {
		if err := enc.Encode(rec); err != nil {
			return nil, err
		}
	}
	return []byte(b.String()), nil
}

func (a Adapter) Parse(stdout []byte) (tool.Parsed, error) {
	now := time.Now().UTC()
	parsed := tool.Parsed{Summary: map[string]int{}}
	seen := map[string]bool{}
	s := bufio.NewScanner(strings.NewReader(string(stdout)))
	s.Buffer(make([]byte, 4096), 1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return tool.Parsed{}, fmt.Errorf("parse dns JSONL: %w", err)
		}
		if r.Host == "" || r.Type == "" || r.Value == "" {
			return tool.Parsed{}, fmt.Errorf("incomplete dns record")
		}
		key := r.Type + "\x00" + r.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		parsed.Summary["records_total"]++
		parsed.Summary["records_"+strings.ToLower(r.Type)]++

		switch r.Type {
		case "A", "AAAA":
			sum := sha256.Sum256([]byte("ip\x00" + r.Value))
			parsed.Assets = append(parsed.Assets, model.Asset{
				ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "ip", Value: r.Value,
				FirstSeen: now, LastSeen: now, Source: "dns", Tags: []string{"dns:" + r.Type, "host:" + r.Host},
			})
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "dns_" + strings.ToLower(r.Type), Asset: r.Value, Confidence: 1})
		case "CNAME":
			sum := sha256.Sum256([]byte("cname\x00" + r.Value))
			parsed.Assets = append(parsed.Assets, model.Asset{
				ID: "asset_" + hex.EncodeToString(sum[:16]), Type: "cname", Value: r.Value,
				FirstSeen: now, LastSeen: now, Source: "dns", Tags: []string{"dns:CNAME", "host:" + r.Host},
			})
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "dns_cname", Asset: r.Value, Confidence: 0.9})
		case "MX":
			parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "dns_mx", Asset: r.Value, Confidence: 0.8})
		case "TXT":
			// Interesting TXT signals for hunters (SPF/DMARC/verification), not stored as assets.
			lower := strings.ToLower(r.Value)
			if strings.Contains(lower, "v=spf1") || strings.Contains(lower, "v=dmarc1") || strings.Contains(lower, "google-site-verification") {
				parsed.Highlights = append(parsed.Highlights, tool.Highlight{Type: "dns_txt_interesting", Asset: r.Value, Confidence: 0.7})
				parsed.Summary["interesting_txt"]++
			}
		}
	}
	if err := s.Err(); err != nil {
		return tool.Parsed{}, err
	}
	return parsed, nil
}

func sanitizeHost(target string) (string, error) {
	target = strings.TrimSpace(strings.ToLower(target))
	target = strings.TrimPrefix(target, "http://")
	target = strings.TrimPrefix(target, "https://")
	if i := strings.IndexAny(target, "/:?#"); i >= 0 {
		target = target[:i]
	}
	target = strings.TrimSuffix(target, ".")
	if target == "" || net.ParseIP(target) != nil || strings.ContainsAny(target, " \\@;&|`$()'") || !strings.Contains(target, ".") {
		return "", fmt.Errorf("dns requires a valid domain host")
	}
	if strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("dns host must not start with a dash")
	}
	return target, nil
}

func profileOr(p, def string) string {
	if strings.TrimSpace(p) == "" {
		return def
	}
	return p
}
