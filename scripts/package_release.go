// Command package_release builds deterministic ARES archives for supported
// desktop/server platforms without requiring Docker, tar, zip, or a C compiler.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/buildinfo"
)

type target struct{ goos, goarch string }
type archiveEntry struct {
	name string
	path string
	mode os.FileMode
}

func main() {
	version := flag.String("version", buildinfo.Version, "release version")
	dist := flag.String("dist", "dist", "output directory")
	targetList := flag.String("targets", "darwin/amd64,darwin/arm64,linux/amd64,linux/arm64,windows/amd64,windows/arm64", "comma-separated GOOS/GOARCH targets")
	flag.Parse()
	if err := run(*version, *dist, *targetList); err != nil {
		fmt.Fprintln(os.Stderr, "package release:", err)
		os.Exit(1)
	}
}

func run(version, dist, targetList string) error {
	version = strings.TrimSpace(version)
	if version == "" || strings.ContainsAny(version, "/\\\x00\r\n") {
		return fmt.Errorf("invalid version %q", version)
	}
	targets, err := parseTargets(targetList)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dist, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "ares-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	checksums := map[string]string{}
	for _, t := range targets {
		base := fmt.Sprintf("ares_%s_%s_%s", version, t.goos, t.goarch)
		exeName := "ares"
		archivePath := filepath.Join(dist, base+".tar.gz")
		if t.goos == "windows" {
			exeName = "ares.exe"
			archivePath = filepath.Join(dist, base+".zip")
		}
		binaryPath := filepath.Join(tmp, base, exeName)
		if err := os.MkdirAll(filepath.Dir(binaryPath), 0o755); err != nil {
			return err
		}
		if err := buildTarget(version, t, binaryPath); err != nil {
			return err
		}
		entries := []archiveEntry{
			{name: base + "/" + exeName, path: binaryPath, mode: 0o755},
			{name: base + "/README.md", path: "README.md", mode: 0o644},
			{name: base + "/CHANGELOG.md", path: "CHANGELOG.md", mode: 0o644},
			{name: base + "/LICENSE", path: "LICENSE", mode: 0o644},
			{name: base + "/CONTRIBUTING.md", path: "CONTRIBUTING.md", mode: 0o644},
			{name: base + "/SECURITY.md", path: "SECURITY.md", mode: 0o644},
			{name: base + "/AGENTS.md", path: "AGENTS.md", mode: 0o644},
			{name: base + "/PLAYBOOK.md", path: "PLAYBOOK.md", mode: 0o644},
			{name: base + "/START-HUNT.md", path: "START-HUNT.md", mode: 0o644},
			{name: base + "/docs/assets/ares-huntkit.png", path: "docs/assets/ares-huntkit.png", mode: 0o644},
			{name: base + "/docs/architecture.md", path: "docs/architecture.md", mode: 0o644},
			{name: base + "/docs/autonomous-assessments.md", path: "docs/autonomous-assessments.md", mode: 0o644},
			{name: base + "/docs/threat-model.md", path: "docs/threat-model.md", mode: 0o644},
			{name: base + "/docs/adapter-development.md", path: "docs/adapter-development.md", mode: 0o644},
			{name: base + "/policies/bug-bounty-safe.yaml", path: "policies/bug-bounty-safe.yaml", mode: 0o644},
			{name: base + "/policies/bug-bounty-active.yaml", path: "policies/bug-bounty-active.yaml", mode: 0o644},
		}
		if t.goos == "windows" {
			err = writeZip(archivePath, entries)
		} else {
			err = writeTarGz(archivePath, entries)
		}
		if err != nil {
			return err
		}
		sum, err := fileSHA256(archivePath)
		if err != nil {
			return err
		}
		checksums[filepath.Base(archivePath)] = sum
		fmt.Println(filepath.ToSlash(archivePath))
	}
	return writeChecksums(filepath.Join(dist, "sha256sums.txt"), checksums)
}

func parseTargets(value string) ([]target, error) {
	allowedOS := map[string]bool{"darwin": true, "linux": true, "windows": true}
	allowedArch := map[string]bool{"amd64": true, "arm64": true}
	seen := map[string]bool{}
	var out []target
	for _, raw := range strings.Split(value, ",") {
		parts := strings.Split(strings.TrimSpace(raw), "/")
		if len(parts) != 2 || !allowedOS[parts[0]] || !allowedArch[parts[1]] {
			return nil, fmt.Errorf("unsupported target %q (use darwin|linux|windows with amd64|arm64)", raw)
		}
		key := parts[0] + "/" + parts[1]
		if !seen[key] {
			seen[key] = true
			out = append(out, target{goos: parts[0], goarch: parts[1]})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no release targets")
	}
	return out, nil
}

func buildTarget(version string, t target, output string) error {
	ldflags := "-s -w -X github.com/pratik90908/ARES/internal/buildinfo.Version=" + version
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", output, "./cmd/ares")
	cmd.Env = replaceEnv(os.Environ(), map[string]string{"CGO_ENABLED": "0", "GOOS": t.goos, "GOARCH": t.goarch})
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s/%s: %w", t.goos, t.goarch, err)
	}
	return nil
}

func replaceEnv(base []string, values map[string]string) []string {
	out := make([]string, 0, len(base)+len(values))
	for _, entry := range base {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		if _, replace := values[strings.ToUpper(key)]; !replace {
			out = append(out, entry)
		}
	}
	for key, value := range values {
		out = append(out, key+"="+value)
	}
	return out
}

func writeZip(path string, entries []archiveEntry) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	for _, entry := range entries {
		data, err := os.ReadFile(entry.path)
		if err != nil {
			_ = zw.Close()
			_ = f.Close()
			return err
		}
		header := &zip.FileHeader{Name: filepath.ToSlash(entry.name), Method: zip.Deflate}
		header.SetMode(entry.mode)
		header.SetModTime(time.Unix(0, 0).UTC())
		w, err := zw.CreateHeader(header)
		if err != nil {
			_ = zw.Close()
			_ = f.Close()
			return err
		}
		if _, err := w.Write(data); err != nil {
			_ = zw.Close()
			_ = f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeTarGz(path string, entries []archiveEntry) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	gz.Header.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gz)
	for _, entry := range entries {
		data, err := os.ReadFile(entry.path)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		header := &tar.Header{Name: filepath.ToSlash(entry.name), Mode: int64(entry.mode.Perm()), Size: int64(len(data)), ModTime: time.Unix(0, 0).UTC(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeChecksums(path string, checksums map[string]string) error {
	names := make([]string, 0, len(checksums))
	for name := range checksums {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "%s  %s\n", checksums[name], name)
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
