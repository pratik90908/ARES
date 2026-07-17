package assessment

import (
	"path/filepath"
	"testing"
)

func TestWindowsBrowserInstallPaths(t *testing.T) {
	env := map[string]string{
		"PROGRAMFILES":      `C:\Program Files`,
		"PROGRAMFILES(X86)": `C:\Program Files (x86)`,
		"LOCALAPPDATA":      `C:\Users\operator\AppData\Local`,
	}
	paths := browserInstallPaths("windows", func(key string) string { return env[key] })
	want := filepath.Join(env["PROGRAMFILES"], "Google", "Chrome", "Application", "chrome.exe")
	for _, path := range paths {
		if path == want {
			return
		}
	}
	t.Fatalf("Chrome path %q absent from %#v", want, paths)
}

func TestLinuxBrowserInstallPathsIncludeSnap(t *testing.T) {
	paths := browserInstallPaths("linux", func(string) string { return "" })
	for _, path := range paths {
		if path == "/snap/bin/chromium" {
			return
		}
	}
	t.Fatalf("snap Chromium path absent from %#v", paths)
}
