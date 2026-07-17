package hunt

import (
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/param"
)

func TestClassifyTarget(t *testing.T) {
	cases := map[string]TargetClass{
		"https://console-stage.example.test/realms/staging-realm/protocol/openid-connect/auth?client_id=x": ClassAuth,
		"https://app.example/sign_in":         ClassAuth,
		"https://api.example/api/v2/projects": ClassAPI,
		"https://app.example/graphql":         ClassGraphQL,
		"https://app.example/assets/app.js":   ClassStatic,
		"https://app.example/page?q=1":        ClassGeneric,
	}
	for u, want := range cases {
		if got := ClassifyTarget(u); got != want {
			t.Errorf("%s: got %s want %s", u, got, want)
		}
	}
}

func TestNoCmdOnOIDCParams(t *testing.T) {
	target := "https://idp.example/realms/r/protocol/openid-connect/auth?client_id=app&response_type=code&state=x&redirect_uri=https://app/cb"
	slots := param.Detect(target, "", nil)
	for _, s := range slots {
		if FamilyFitsSlot("cmd", s, target) {
			t.Fatalf("cmd must not fit OIDC param %s", s.Name)
		}
		if FamilyFitsSlot("ssti", s, target) {
			t.Fatalf("ssti must not fit OIDC param %s", s.Name)
		}
	}
	// redirect_uri may fit ssrf
	foundSSRF := false
	for _, s := range slots {
		if s.Name == "redirect_uri" && FamilyFitsSlot("ssrf", s, target) {
			foundSSRF = true
		}
	}
	if !foundSSRF {
		t.Fatal("redirect_uri should fit ssrf on auth URL")
	}
}

func TestCmdFitsHostParam(t *testing.T) {
	s := param.Slot{Where: "query", Name: "host", Value: "1.2.3.4", Score: 50, Hints: []string{"cmd"}}
	if !FamilyFitsSlot("cmd", s, "https://app.example/diag") {
		t.Fatal("cmd should fit host param")
	}
}

func TestAuthPacksForKeycloak(t *testing.T) {
	packs := AuthPacksForTarget("https://x/realms/r/protocol/openid-connect/token")
	has := false
	for _, p := range packs {
		if p == "auth.ropc" {
			has = true
		}
	}
	if !has {
		t.Fatalf("expected auth.ropc, got %v", packs)
	}
}

func TestAuthPacksDoNotTreatEveryLoginAsOAuth(t *testing.T) {
	if packs := AuthPacksForTarget("https://x/login.do"); len(packs) != 0 {
		t.Fatalf("plain login should not imply OAuth: %v", packs)
	}
	packs := AuthPacksForTarget("https://x/oauth/authorize?client_id=1")
	found := false
	for _, pack := range packs {
		found = found || pack == "auth.oauth"
	}
	if !found {
		t.Fatalf("OAuth authorize endpoint lost OAuth pack: %v", packs)
	}
}

func TestFamiliesForAuth(t *testing.T) {
	fams := FamiliesForTarget("https://x/oauth/authorize?client_id=1", "critical")
	for _, f := range fams {
		if f == "cmd" || f == "ssti" {
			t.Fatalf("auth target must not seed %s by default: %v", f, fams)
		}
	}
	// Auth still gets inject diversity (ssrf/xss/sqli), not auth packs alone
	want := map[string]bool{"ssrf": true, "xss": true, "sqli": true}
	for _, f := range fams {
		delete(want, f)
	}
	if len(want) > 0 {
		t.Fatalf("auth families missing inject diversity %v; got %v", want, fams)
	}
}

func TestCapabilityPacksDiverseAPI(t *testing.T) {
	packs := CapabilityPacksForTarget("https://api.example/api/v2/projects")
	hasAuthz, hasLive := false, false
	for _, p := range packs {
		if strings.HasPrefix(p, "authz.") {
			hasAuthz = true
		}
		if strings.HasPrefix(p, "live.") {
			hasLive = true
		}
		if strings.HasPrefix(p, "auth.ropc") || strings.HasPrefix(p, "auth.oauth") {
			t.Fatalf("plain API should not seed IdP auth packs: %v", packs)
		}
	}
	if !hasAuthz || !hasLive {
		t.Fatalf("API capability packs should include authz+live, got %v", packs)
	}
}

func TestPackCriticalityInjectBeatsAuthDefault(t *testing.T) {
	if PackCriticality("inject.sqli") <= PackCriticality("auth.oauth") {
		t.Fatalf("sqli (%d) should outrank oauth (%d)", PackCriticality("inject.sqli"), PackCriticality("auth.oauth"))
	}
	if PackCriticality("inject.ssrf") <= PackCriticality("auth.ropc") {
		t.Fatalf("ssrf (%d) should outrank or match-band above ropc (%d)", PackCriticality("inject.ssrf"), PackCriticality("auth.ropc"))
	}
	if ClassOfPack("inject.sqli") != CapInject || ClassOfPack("auth.ropc") != CapAuth {
		t.Fatal("ClassOfPack mapping broken")
	}
}
