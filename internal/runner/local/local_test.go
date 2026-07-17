package local

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pratik90908/ARES/internal/runner"
)

func TestTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is Unix-only")
	}
	r := Runner{BaseDir: t.TempDir(), AllowedEnvironment: []string{"PATH"}}
	got := r.Run(context.Background(), runner.Request{Binary: "/bin/sh", Args: []string{"-c", "sleep 5"}, Timeout: 20 * time.Millisecond})
	if !got.TimedOut {
		t.Fatalf("expected timeout, got %#v", got)
	}
}
func TestSeparateOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is Unix-only")
	}
	r := Runner{BaseDir: t.TempDir()}
	got := r.Run(context.Background(), runner.Request{Binary: "/bin/sh", Args: []string{"-c", "printf out; printf err >&2"}, Timeout: time.Second})
	if string(got.Stdout) != "out" || string(got.Stderr) != "err" {
		t.Fatalf("outputs mixed: %q %q", got.Stdout, got.Stderr)
	}
}

func TestEnvironmentUsesIsolatedHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is Unix-only")
	}
	base := t.TempDir()
	r := Runner{BaseDir: base, AllowedEnvironment: []string{"PATH", "HOME"}}
	got := r.Run(context.Background(), runner.Request{Binary: "/bin/sh", Args: []string{"-c", "printf %s \"$HOME\""}, Timeout: time.Second})
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	if string(got.Stdout) == "" || string(got.Stdout) == os.Getenv("HOME") || !strings.HasPrefix(string(got.Stdout), base) {
		t.Fatalf("runner exposed non-isolated HOME: %q", got.Stdout)
	}
}

func TestWindowsEnvironmentMatchesPathCaseInsensitivelyAndIsolatesProfiles(t *testing.T) {
	work := `C:\ares\run`
	env := isolatedEnvironment(work, "windows", []string{
		`Path=C:\Windows\System32`,
		`USERPROFILE=C:\Users\operator`,
		`TEMP=C:\Users\operator\Temp`,
	}, []string{"PATH", "USERPROFILE", "TEMP"})
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, `Path=C:\Windows\System32`) {
		t.Fatalf("case-insensitive PATH was not preserved: %s", joined)
	}
	if strings.Contains(joined, `C:\Users\operator`) {
		t.Fatalf("host profile leaked into isolated environment: %s", joined)
	}
	for _, required := range []string{"USERPROFILE=" + work, "TEMP=" + work, "LOCALAPPDATA="} {
		if !strings.Contains(joined, required) {
			t.Fatalf("missing %s in %s", required, joined)
		}
	}
}
