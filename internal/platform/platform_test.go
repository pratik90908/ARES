package platform

import "testing"

func TestExecutableNameFor(t *testing.T) {
	if got := ExecutableNameFor("windows", "ares"); got != "ares.exe" {
		t.Fatalf("windows executable = %q", got)
	}
	if got := ExecutableNameFor("linux", "ares"); got != "ares" {
		t.Fatalf("linux executable = %q", got)
	}
	if got := ExecutableNameFor("windows", "ares.exe"); got != "ares.exe" {
		t.Fatalf("existing suffix changed: %q", got)
	}
}
