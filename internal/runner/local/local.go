package local

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/runner"
)

type Runner struct {
	BaseDir            string
	AllowedEnvironment []string
}

func (Runner) Name() string { return "local" }
func (r Runner) Run(ctx context.Context, req runner.Request) runner.Result {
	res := runner.Result{StartedAt: time.Now().UTC(), ExitCode: -1}
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	work, err := os.MkdirTemp(r.BaseDir, "ares-run-")
	if err != nil {
		res.Err = err
		res.EndedAt = time.Now().UTC()
		return res
	}
	defer os.RemoveAll(work)
	cmd := exec.CommandContext(ctx, req.Binary, req.Args...)
	cmd.Dir = work
	cmd.Env = isolatedEnvironment(work, runtime.GOOS, os.Environ(), r.AllowedEnvironment)
	cmd.Env = append(cmd.Env, req.Environment...)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err = cmd.Run()
	res.Stdout = out.Bytes()
	res.Stderr = stderr.Bytes()
	res.EndedAt = time.Now().UTC()
	res.Err = err
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
	}
	return res
}

func isolatedEnvironment(work, goos string, inherited, allowedKeys []string) []string {
	allowed := map[string]bool{}
	for _, key := range allowedKeys {
		allowed[strings.ToUpper(strings.TrimSpace(key))] = true
	}
	isolationKeys := map[string]bool{
		"HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true,
		"XDG_CONFIG_HOME": true, "USERPROFILE": true,
		"APPDATA": true, "LOCALAPPDATA": true,
	}
	var out []string
	for _, entry := range inherited {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToUpper(parts[0])
		if allowed[key] && !isolationKeys[key] {
			out = append(out, entry)
		}
	}
	out = append(out,
		"HOME="+work,
		"TMPDIR="+work,
		"XDG_CONFIG_HOME="+filepath.Join(work, ".config"),
		"NO_COLOR=1",
		"TERM=dumb",
	)
	if goos == "windows" {
		out = append(out,
			"USERPROFILE="+work,
			"TEMP="+work,
			"TMP="+work,
			"APPDATA="+filepath.Join(work, "AppData", "Roaming"),
			"LOCALAPPDATA="+filepath.Join(work, "AppData", "Local"),
		)
	}
	return out
}
