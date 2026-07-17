//go:build windows

package assessment

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// Chromium on Windows adopts explicitly inherited pipe handles supplied via
// --remote-debugging-io-pipes. Go's os.Pipe handles are inheritable and
// AdditionalInheritedHandles constrains CreateProcess to these child ends.
func newCDPProcess(executable string, args []string) (*cdpProcess, error) {
	childRead, parentWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	parentRead, childWrite, err := os.Pipe()
	if err != nil {
		_ = childRead.Close()
		_ = parentWrite.Close()
		return nil, err
	}
	readHandle := strconv.FormatUint(uint64(uint32(childRead.Fd())), 10)
	writeHandle := strconv.FormatUint(uint64(uint32(childWrite.Fd())), 10)
	args = append(args, "--remote-debugging-io-pipes="+readHandle+","+writeHandle)
	cmd := exec.Command(executable, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		AdditionalInheritedHandles: []syscall.Handle{
			syscall.Handle(childRead.Fd()),
			syscall.Handle(childWrite.Fd()),
		},
	}
	return &cdpProcess{
		cmd: cmd, in: parentWrite, out: parentRead,
		children: []*os.File{childRead, childWrite},
	}, nil
}
