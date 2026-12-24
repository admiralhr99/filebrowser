package sandbox

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// EndSession kills all processes of a session. Unlike their group, those of a
// command cannot leave it. The process that has started the session must not
// have been waited for, or its number may already belong to another one.
func EndSession(session int) error {
	inSession := func(p process) bool { return p.session == session && p.state != "Z" && p.state != "X" }

	// They can start others until they are gone.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		processes, err := findProcesses(inSession)
		if err != nil || len(processes) == 0 {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d processes of the command do not end", len(processes))
		}
		for _, p := range processes {
			// The kernel ensures that nobody in the group gets away by a fork.
			_ = unix.Kill(-p.group, unix.SIGKILL)
		}
	}
}
