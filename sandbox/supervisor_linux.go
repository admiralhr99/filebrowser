package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// supervisor changes the mode and owner of files on behalf of a command, but
// only of those in dirs. The command waits for the result as if the kernel did it.
//
// Merely checking the call would not do: another thread of the command could
// change the path before the kernel reads it. This does not apply to signals,
// which have no arguments in memory that matter.
type supervisor struct {
	arch     architecture
	dirs     []string // absolute and without links
	home     string   // identifies the processes of the command
	listener int
}

// errContinue lets the kernel perform the system call after all.
var errContinue = errors.New("continue")

// notification is struct seccomp_notif.
type notification struct {
	id    uint64
	pid   uint32
	flags uint32
	call  int32
	arch  uint32
	ip    uint64
	args  [6]uint64
}

// response is struct seccomp_notif_resp.
type response struct {
	id    uint64
	value int64
	err   int32
	flags uint32
}

// supervise starts a supervisor for the command that gets the returned file, by
// which it sends the listener. It ends along with the processes of the command,
// or if the file is closed without the command having started.
func supervise(scope, home string) (*os.File, error) {
	s := &supervisor{arch: architectures[runtime.GOARCH], home: home}
	for _, dir := range []string{scope, home} {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
		s.dirs = append(s.dirs, dir)
	}

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, os.NewSyscallError("socketpair", err)
	}
	socket := os.NewFile(uintptr(pair[1]), "supervisor")

	go func() {
		listener, err := receiveFile(pair[0])
		_ = unix.Close(pair[0])
		if err != nil {
			return // The command has not started.
		}
		defer unix.Close(listener)
		s.listener = listener
		if err := s.serve(); err != nil {
			log.Printf("sandbox: %v", err)
		}
	}()
	return socket, nil
}

func receiveFile(socket int) (int, error) {
	data, control := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	for {
		_, n, _, _, err := unix.Recvmsg(socket, data, control, unix.MSG_CMSG_CLOEXEC)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return -1, err
		}
		messages, err := unix.ParseSocketControlMessage(control[:n])
		if err != nil || len(messages) != 1 {
			return -1, errors.Join(err, os.ErrInvalid)
		}
		files, err := unix.ParseUnixRights(&messages[0])
		if err != nil || len(files) != 1 {
			return -1, errors.Join(err, os.ErrInvalid)
		}
		return files[0], nil
	}
}

func (s *supervisor) serve() error {
	for {
		poll := []unix.PollFd{{Fd: int32(s.listener), Events: unix.POLLIN}}
		if _, err := unix.Poll(poll, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return os.NewSyscallError("poll", err)
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			return nil // None of the processes is left.
		}

		var n notification
		if err := s.ioctl(unix.SECCOMP_IOCTL_NOTIF_RECV, unsafe.Pointer(&n)); err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINTR) {
				continue // The process was killed in the meantime.
			}
			return os.NewSyscallError("ioctl", err)
		}

		r := response{id: n.id}
		if err := s.handle(&n); errors.Is(err, errContinue) {
			r.flags = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
		} else if err != nil {
			errno := unix.EPERM
			_ = errors.As(err, &errno)
			r.err = -int32(errno)
		}
		if err := s.ioctl(unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&r)); err != nil && !errors.Is(err, unix.ENOENT) {
			return os.NewSyscallError("ioctl", err)
		}
	}
}

func (s *supervisor) ioctl(request uintptr, arg unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(s.listener), request, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// handle performs the system call that n is about.
func (s *supervisor) handle(n *notification) error {
	arg := func(i int) int { return int(int32(n.args[i])) } // -1 is common

	switch call := uint32(n.call); call {
	case unix.SYS_FCHMODAT:
		return s.chmod(n, arg(0), n.args[1], uint32(arg(2)), 0)
	case unix.SYS_FCHMODAT2:
		return s.chmod(n, arg(0), n.args[1], uint32(arg(2)), arg(3))
	case unix.SYS_FCHOWNAT:
		return s.chown(n, arg(0), n.args[1], arg(2), arg(3), arg(4))
	case s.arch.chmod:
		return s.chmod(n, unix.AT_FDCWD, n.args[0], uint32(arg(1)), 0)
	case s.arch.chown:
		return s.chown(n, unix.AT_FDCWD, n.args[0], arg(1), arg(2), 0)
	case s.arch.lchown:
		return s.chown(n, unix.AT_FDCWD, n.args[0], arg(1), arg(2), unix.AT_SYMLINK_NOFOLLOW)
	case unix.SYS_KILL:
		switch process := arg(0); {
		case process == -1: // all processes
			return unix.EPERM
		case process < 0:
			return s.signalGroup(-process, unix.Signal(arg(1)))
		case process == 0:
			group, err := unix.Getpgid(int(n.pid))
			if err != nil {
				return err
			}
			return s.signalGroup(group, unix.Signal(arg(1)))
		default:
			return s.signal(process)
		}
	case unix.SYS_TKILL, unix.SYS_TGKILL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO:
		return s.signal(arg(0))
	default:
		return unix.ENOSYS
	}
}

// signal returns errContinue if process is part of the command.
func (s *supervisor) signal(process int) error {
	if process <= 0 {
		return unix.EINVAL
	}
	if err := s.owns(process); err != nil {
		return err
	}
	return errContinue
}

// signalGroup sends a signal to a group of processes, provided that all of them
// are part of the command. The kernel must not do that, since a process can join
// the group of the server after this has been checked.
func (s *supervisor) signalGroup(group int, signal unix.Signal) error {
	processes, err := findProcesses(func(p process) bool { return p.group == group })
	if err != nil {
		return err
	}

	var handles []int
	defer func() {
		for _, handle := range handles {
			_ = unix.Close(handle)
		}
	}()
	for _, p := range processes {
		handle, err := unix.PidfdOpen(p.id, 0)
		if errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return err
		}
		handles = append(handles, handle)
		if err := s.owns(p.id); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}

	err = unix.ESRCH
	for _, handle := range handles {
		if unix.PidfdSendSignal(handle, signal, nil, 0) == nil {
			err = nil
		}
	}
	return err
}

// owns returns an error if a process is not part of the command. It has the home
// directory that has only been made for this command in its environment, unless
// it was started without. Nothing can add it to that of other processes.
func (s *supervisor) owns(process int) error {
	environment, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", process))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return unix.ESRCH
	}
	if err != nil {
		return unix.EPERM
	}
	if slices.Contains(strings.Split(string(environment), "\x00"), "HOME="+s.home) {
		return nil
	}
	// One that has ended has no environment anymore, but signals do not matter.
	if p, err := readProcess(process); err == nil && p.state == "Z" {
		return nil
	}
	return unix.EPERM
}

// process is an entry of /proc.
type process struct {
	id, group, session int
	state              string
}

// findProcesses returns the processes that match.
func findProcesses(match func(process) bool) ([]process, error) {
	proc, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer proc.Close()
	names, err := proc.Readdirnames(-1)
	if err != nil {
		return nil, err
	}

	var processes []process
	for _, name := range names {
		id, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		if p, err := readProcess(id); err == nil && match(p) {
			processes = append(processes, p)
		}
	}
	return processes, nil
}

func readProcess(id int) (process, error) {
	p := process{id: id}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", id))
	if err != nil {
		return p, err
	}
	// The name, which is in parentheses, can contain anything.
	var parent int
	_, err = fmt.Sscan(string(stat[bytes.LastIndexByte(stat, ')')+1:]), &p.state, &parent, &p.group, &p.session)
	return p, err
}

func (s *supervisor) chmod(n *notification, dir int, path uint64, mode uint32, flags int) error {
	file, err := s.open(n, dir, path, flags)
	if err != nil {
		return err
	}
	defer unix.Close(file)

	var stat unix.Stat_t
	if err := unix.Fstat(file, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT == unix.S_IFLNK {
		return unix.EOPNOTSUPP
	}
	return unix.Chmod(fdPath(file), mode&0o7777)
}

func (s *supervisor) chown(n *notification, dir int, path uint64, uid, gid, flags int) error {
	file, err := s.open(n, dir, path, flags)
	if err != nil {
		return err
	}
	defer unix.Close(file)
	return unix.Fchownat(file, "", uid, gid, unix.AT_EMPTY_PATH)
}

func fdPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }

// open returns a handle of the file that the process refers to, provided that it
// is in one of the directories. This goes by where the kernel has found it, so
// it does not matter what the path looked like or is changed to. The handle
// gives no access to the content, and opening it has no effect on the file.
func (s *supervisor) open(n *notification, dir int, address uint64, flags int) (int, error) {
	if flags&^(unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH) != 0 {
		return -1, unix.EINVAL
	}
	path, err := readString(n.pid, address)
	if err != nil {
		return -1, err
	}

	mode := unix.O_PATH | unix.O_CLOEXEC
	if flags&unix.AT_SYMLINK_NOFOLLOW != 0 {
		mode |= unix.O_NOFOLLOW
	}
	process := fmt.Sprintf("/proc/%d", n.pid)
	base := process + "/cwd"
	if dir != unix.AT_FDCWD {
		base = fmt.Sprintf("%s/fd/%d", process, dir)
	}
	// C libraries use this for open files. It must not be about the server.
	for _, prefix := range []string{"/proc/self", "/proc/thread-self", "/dev"} {
		if rest, ok := strings.CutPrefix(path, prefix+"/fd/"); ok {
			path = process + "/fd/" + rest
		}
	}
	switch {
	case path == "" && flags&unix.AT_EMPTY_PATH == 0:
		return -1, unix.ENOENT
	case path == "":
		path, mode = base, mode&^unix.O_NOFOLLOW
	case !strings.HasPrefix(path, "/"):
		path = base + "/" + path
	}

	file, err := unix.Open(path, mode, 0)
	if err != nil {
		return -1, err
	}
	// All of the above is about another process if this one is gone.
	if err := s.ioctl(unix.SECCOMP_IOCTL_NOTIF_ID_VALID, unsafe.Pointer(&n.id)); err != nil {
		_ = unix.Close(file)
		return -1, err
	}

	found, err := os.Readlink(fdPath(file))
	if err != nil || !slices.ContainsFunc(s.dirs, func(dir string) bool {
		return found == dir || strings.HasPrefix(found, strings.TrimSuffix(dir, "/")+"/")
	}) {
		_ = unix.Close(file)
		return -1, unix.EPERM
	}
	return file, nil
}

// readString reads a path from the memory of a process.
func readString(pid uint32, address uint64) (string, error) {
	memory, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return "", err
	}
	defer memory.Close()

	// The next page may not be accessible, so do not read across the boundary.
	pageSize := uint64(os.Getpagesize())
	var path []byte
	for len(path) < unix.PathMax {
		page := make([]byte, pageSize-address%pageSize)
		n, err := memory.ReadAt(page, int64(address))
		if end := bytes.IndexByte(page[:n], 0); end >= 0 {
			return string(append(path, page[:end]...)), nil
		}
		if err != nil {
			return "", unix.EFAULT
		}
		path = append(path, page...)
		address += uint64(len(page))
	}
	return "", unix.ENAMETOOLONG
}
