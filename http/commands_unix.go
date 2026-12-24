//go:build unix && !linux

package fbhttp

import (
	"os/exec"
	"syscall"
)

// isolateCommand makes killCommand also apply to what the command starts.
func isolateCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killCommand(cmd *exec.Cmd) {
	// The number may belong to another process once this one has been waited for.
	if cmd.Process.Signal(syscall.Signal(0)) == nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func waitCommand(cmd *exec.Cmd) error { return cmd.Wait() }
