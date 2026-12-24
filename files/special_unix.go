//go:build unix

package files

import (
	"os"
	"syscall"
)

// nonBlock keeps the opening of a file from waiting for something else.
const nonBlock = syscall.O_NONBLOCK

func clearNonBlock(file *os.File) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := conn.Control(func(fd uintptr) { setErr = syscall.SetNonblock(int(fd), false) }); err != nil {
		return err
	}
	return setErr
}
