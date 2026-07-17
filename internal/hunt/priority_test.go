package hunt

import "testing"

func TestCriticalOrderBeatsAuthz(t *testing.T) {
	if FamilyCriticality("cmd") <= PackCriticality("authz.bola") {
		t.Fatalf("cmd must outrank bola")
	}
	if FamilyCriticality("sqli") <= PackCriticality("authz.bola") {
		t.Fatalf("sqli must outrank bola")
	}
	if FamilyCriticality("xss") >= FamilyCriticality("sqli") {
		t.Fatalf("sqli must outrank xss (got xss=%d sqli=%d)", FamilyCriticality("xss"), FamilyCriticality("sqli"))
	}
	order := CriticalInjectFamilies()
	if order[0] != "cmd" || order[len(order)-1] != "xss" {
		t.Fatalf("order %#v", order)
	}
}

func TestSeedInjectionPriorities(t *testing.T) {
	// unit-level: priority math
	priCmd := FamilyCriticality("cmd") + 20
	priBola := TierAuthz + 40
	if priCmd <= priBola {
		t.Fatalf("cmd hyp %d should beat max bola %d", priCmd, priBola)
	}
	// Auth must not outrank high inject by base criticality alone
	if PackCriticality("auth.ropc") > PackCriticality("inject.sqli") {
		t.Fatalf("ropc base must not exceed sqli")
	}
}
