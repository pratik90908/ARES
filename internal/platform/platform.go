// Package platform centralizes the small OS differences that affect process
// execution and release portability. Security semantics remain identical.
package platform

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func ExecutableName(name string) string {
	return ExecutableNameFor(runtime.GOOS, name)
}

func ExecutableNameFor(goos, name string) string {
	if goos == "windows" && filepath.Ext(name) == "" {
		return name + ".exe"
	}
	return name
}

func IsExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0)
}

// IsolatedToolEnvironment gives optional native adapters a private home/temp
// while retaining only the OS variables necessary to start child processes.
func IsolatedToolEnvironment(home string) []string {
	keep := map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true}
	var out []string
	for _, entry := range os.Environ() {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) == 2 && keep[strings.ToUpper(parts[0])] {
			out = append(out, entry)
		}
	}
	out = append(out,
		"HOME="+home,
		"TMPDIR="+home,
		"XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"NO_COLOR=1",
		"TERM=dumb",
	)
	if runtime.GOOS == "windows" {
		out = append(out,
			"USERPROFILE="+home,
			"TEMP="+home,
			"TMP="+home,
			"APPDATA="+filepath.Join(home, "AppData", "Roaming"),
			"LOCALAPPDATA="+filepath.Join(home, "AppData", "Local"),
		)
	}
	return out
}
