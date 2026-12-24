package fbhttp

import (
	"errors"
	"log"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/filebrowser/filebrowser/v2/sandbox"
)

// isolateCommand makes killCommand also apply to what the command starts.
func isolateCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func killCommand(cmd *exec.Cmd) {
	// The number may belong to another process once this one has been waited for.
	if cmd.Process.Signal(syscall.Signal(0)) == nil {
		if err := sandbox.EndSession(cmd.Process.Pid); err != nil {
			log.Print(err)
		}
	}
}

// waitCommand waits for the command to end, and then ends what it has left in
// the background. Nobody would be able to do that later.
func waitCommand(cmd *exec.Cmd) error {
	for {
		// This keeps the number of the process.
		err := unix.Waitid(unix.P_PID, cmd.Process.Pid, nil, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err := sandbox.EndSession(cmd.Process.Pid); err != nil {
		log.Print(err)
	}
	return cmd.Wait()
}
