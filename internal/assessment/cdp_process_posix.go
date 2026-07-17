//go:build !windows

package assessment

import (
	"os"
	"os/exec"
)

// Chromium's POSIX remote-debugging pipe contract reads on fd 3 and writes on
// fd 4. exec.Cmd.ExtraFiles maps these two child endpoints exactly there.
func newCDPProcess(executable string, args []string) (*cdpProcess, error) {
	toBrowserR, toBrowserW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	fromBrowserR, fromBrowserW, err := os.Pipe()
	if err != nil {
		_ = toBrowserR.Close()
		_ = toBrowserW.Close()
		return nil, err
	}
	cmd := exec.Command(executable, args...)
	cmd.ExtraFiles = []*os.File{toBrowserR, fromBrowserW}
	return &cdpProcess{
		cmd: cmd, in: toBrowserW, out: fromBrowserR,
		children: []*os.File{toBrowserR, fromBrowserW},
	}, nil
}
