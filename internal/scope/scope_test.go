package scope

import "testing"

func TestDomainAndWildcardMatching(t *testing.T) {
	m := Manifest{Version: 1, AllowedDomains: []string{"example.com", "*.example.com"}, Exclusions: []string{"admin.example.com"}}
	cases := []struct {
		target  string
		allowed bool
	}{{"example.com", true}, {"api.example.com", true}, {"deep.api.example.com", true}, {"admin.example.com", false}, {"evil-example.com", false}, {"example.com.evil.test", false}}
	for _, tc := range cases {
		if got := m.Check(tc.target).Allowed; got != tc.allowed {
			t.Errorf("Check(%q)=%v, want %v", tc.target, got, tc.allowed)
		}
	}
}
func TestCIDRPortsAndPaths(t *testing.T) {
	m := Manifest{Version: 1, AllowedIPs: []string{"192.0.2.0/24"}, AllowedPorts: []int{443}, AllowedPaths: []string{"/api/*"}}
	if !m.Check("https://192.0.2.4:443/api/v1").Allowed {
		t.Fatal("expected URL in scope")
	}
	if m.Check("https://192.0.2.4:8443/api/v1").Allowed {
		t.Fatal("unexpected port allowed")
	}
	if m.Check("https://192.0.2.4:443/admin").Allowed {
		t.Fatal("unexpected path allowed")
	}
	if m.Check("192.0.3.4").Allowed {
		t.Fatal("unexpected IP allowed")
	}
}
func TestInvalidWildcard(t *testing.T) {
	if err := (Manifest{Version: 1, AllowedDomains: []string{"api.*.example.com"}}).Validate(); err == nil {
		t.Fatal("expected invalid wildcard")
	}
}
func TestRedirectMustBeRevalidated(t *testing.T) {
	m := Manifest{Version: 1, AllowedDomains: []string{"example.com"}}
	if !m.Check("https://example.com/start").Allowed {
		t.Fatal("initial URL should be allowed")
	}
	if m.Check("https://evil.test/redirected").Allowed {
		t.Fatal("redirect destination escaped scope")
	}
}
