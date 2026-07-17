package dns

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

type staticResolver struct {
	hosts map[string][]string
	cname map[string]string
	mx    map[string][]*net.MX
	txt   map[string][]string
}

func (s staticResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if v, ok := s.hosts[host]; ok {
		return append([]string(nil), v...), nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func (s staticResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if v, ok := s.cname[host]; ok {
		return v, nil
	}
	return host + ".", nil
}
func (s staticResolver) LookupMX(ctx context.Context, host string) ([]*net.MX, error) {
	if v, ok := s.mx[host]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func (s staticResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	if v, ok := s.txt[host]; ok {
		return append([]string(nil), v...), nil
	}
	return nil, nil
}

// dialStub implements the methods used via a custom net.Resolver by injecting
// through Adapter.Resolver with a custom Dial is hard; we unit-test Parse and
// Build, and use Execute with DefaultResolver only in integration-style cases.
// Here we test Parse thoroughly and Build safety.

func TestBuildRejectsUnsafe(t *testing.T) {
	a := Adapter{}
	if _, err := a.Build("evil.com;id", "passive"); err == nil {
		t.Fatal("expected rejection")
	}
	if _, err := a.Build("not a domain", "passive"); err == nil {
		t.Fatal("expected rejection")
	}
	p, err := a.Build("api.example.com", "passive")
	if err != nil {
		t.Fatal(err)
	}
	if p.Binary != "ares-native://dns" || p.Args[1] != "api.example.com" {
		t.Fatalf("unexpected plan: %#v", p)
	}
}

func TestParseDNSRecords(t *testing.T) {
	a := Adapter{}
	lines := []record{
		{Host: "api.example.com", Type: "A", Value: "1.2.3.4"},
		{Host: "api.example.com", Type: "CNAME", Value: "cdn.example.net"},
		{Host: "api.example.com", Type: "TXT", Value: "v=spf1 include:_spf.example.com ~all"},
	}
	var b strings.Builder
	for _, r := range lines {
		raw, _ := json.Marshal(r)
		b.Write(raw)
		b.WriteByte('\n')
	}
	p, err := a.Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary["records_total"] != 3 || p.Summary["records_a"] != 1 {
		t.Fatalf("summary: %#v", p.Summary)
	}
	if len(p.Assets) != 2 { // A + CNAME
		t.Fatalf("assets: %#v", p.Assets)
	}
	if p.Summary["interesting_txt"] != 1 {
		t.Fatalf("expected interesting txt: %#v", p.Summary)
	}
}

func TestHealthAvailable(t *testing.T) {
	h := Adapter{}.Health(context.Background())
	if !h.Available {
		t.Fatal(h)
	}
}

func TestExecuteLiveLocal(t *testing.T) {
	// Use a well-known public domain; skip if DNS is blocked.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a := Adapter{}
	out, err := a.Execute(ctx, "localhost.localdomain", "passive")
	// May fail on some systems; only assert no panic and parse empty-or-valid.
	if err != nil {
		t.Skip("local DNS unavailable:", err)
	}
	if _, err := a.Parse(out); err != nil {
		t.Fatal(err)
	}
}
