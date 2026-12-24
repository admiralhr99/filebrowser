package sandbox

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// architecture describes the system calls of a CPU architecture. All of those
// that are supported are little-endian, which loadArg relies on.
type architecture struct {
	audit uint32 // what the kernel calls it
	// These only exist on older ones. The others have the same number everywhere,
	// or at least the same name.
	chmod, chown, lchown uint32
	socketcall           uint32   // performs what its first argument says
	denied               []uint32 // lchown and chown with 16-bit IDs, inotify_init
	fcntl                []uint32
}

var architectures = map[string]architecture{
	"amd64":   {audit: unix.AUDIT_ARCH_X86_64, chmod: 90, chown: 92, lchown: 94, denied: []uint32{253}, fcntl: []uint32{72}},
	"386":     {audit: unix.AUDIT_ARCH_I386, chmod: 15, chown: 212, lchown: 198, socketcall: 102, denied: []uint32{16, 182, 291}, fcntl: []uint32{55, 221}},
	"arm":     {audit: unix.AUDIT_ARCH_ARM, chmod: 15, chown: 212, lchown: 198, denied: []uint32{16, 182, 316}, fcntl: []uint32{55, 221}},
	"arm64":   {audit: unix.AUDIT_ARCH_AARCH64, fcntl: []uint32{25}},
	"riscv64": {audit: unix.AUDIT_ARCH_RISCV64, fcntl: []uint32{25}},
	"loong64": {audit: unix.AUDIT_ARCH_LOONGARCH64, fcntl: []uint32{25}},
}

// supervised returns the system calls that change the mode or owner of a file by
// its path. Landlock does not cover them, so they would work outside of the
// scope too. The server performs them instead, see supervisor.
func (a architecture) supervised() []uint32 {
	calls := []uint32{unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2, unix.SYS_FCHOWNAT}
	if a.chmod != 0 {
		calls = append(calls, a.chmod, a.chown, a.lchown)
	}
	return calls
}

// attributeCalls change other attributes of files by their path. They are said
// not to be supported, which programs have to expect. The variants for open
// files remain, since only those that Landlock allows can be opened.
var attributeCalls = []uint32{
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_SETXATTRAT,
	unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_REMOVEXATTRAT,
	unix.SYS_FILE_SETATTR,
}

// unavailableCalls are said not to exist.
var unavailableCalls = []uint32{
	// This performs other system calls without passing the filter.
	unix.SYS_IO_URING_SETUP,
	// These tell the names of files that are changed anywhere. Programs check for
	// changes by themselves instead.
	unix.SYS_INOTIFY_INIT1, unix.SYS_FANOTIFY_INIT,
	// This opens files without their path.
	unix.SYS_OPEN_BY_HANDLE_AT,
}

// processCalls change how other processes run, including the server, and which
// of their arguments is the process. A limit can be used to stop it.
var processCalls = map[uint32]uint32{
	unix.SYS_PRLIMIT64:          0,
	unix.SYS_SCHED_SETAFFINITY:  0,
	unix.SYS_SCHED_SETATTR:      0,
	unix.SYS_SCHED_SETPARAM:     0,
	unix.SYS_SCHED_SETSCHEDULER: 0,
	unix.SYS_SETPRIORITY:        1,
	unix.SYS_IOPRIO_SET:         1,
}

// signalCalls are supervised as well if Landlock cannot restrict them to the
// command, which would be able to stop the server. Their first argument is the
// process.
var signalCalls = []uint32{
	unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_TGKILL,
	unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
}

// The offsets in struct seccomp_data, which the filter gets.
const (
	callOffset = 0
	archOffset = 4
	argsOffset = 16
)

// fioSetOwn is FIOSETOWN, which does the same as F_SETOWN.
const fioSetOwn = 0x8901

// x32Bit marks the calls of the x32 ABI, which have numbers of their own.
const x32Bit = 0x40000000

func load(offset uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
}

// loadArg loads the lower half of an argument, as the filter works with 32 bits.
func loadArg(n uint32) unix.SockFilter { return load(argsOffset + 8*n) }

func ret(action uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: action}
}

func fail(errno unix.Errno) unix.SockFilter {
	return ret(unix.SECCOMP_RET_ERRNO | uint32(errno))
}

// ifEqual skips as many instructions as given, depending on the comparison.
func ifEqual(value uint32, yes, no uint8) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: value, Jt: yes, Jf: no}
}

// filterBuilder puts together the program that decides on every system call.
type filterBuilder []unix.SockFilter

// on decides on system calls regardless of their arguments.
func (f *filterBuilder) on(action unix.SockFilter, calls ...uint32) {
	for _, call := range calls {
		*f = append(*f, ifEqual(call, 0, 1), action)
	}
}

// onArg decides on a system call by whether one of its arguments, of which only
// the bits in mask matter, has one of the given values.
func (f *filterBuilder) onArg(call, arg, mask uint32, values []uint32, then, otherwise unix.SockFilter) {
	n := uint8(len(values))
	*f = append(*f,
		ifEqual(call, 0, n+4),
		loadArg(arg),
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: mask},
	)
	for i, value := range values {
		*f = append(*f, ifEqual(value, n-uint8(i), 0))
	}
	*f = append(*f, otherwise, then)
}

// callFilter returns the program that decides on every system call. Without a
// supervisor, those meant for it fail.
func callFilter(arch architecture, supervisor, network, signals bool) []unix.SockFilter {
	allow := ret(unix.SECCOMP_RET_ALLOW)
	const all = ^uint32(0)

	f := filterBuilder{
		// The numbers are different ones for programs of another architecture.
		load(archOffset),
		ifEqual(arch.audit, 1, 0),
		ret(unix.SECCOMP_RET_KILL_PROCESS),
		load(callOffset),
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32Bit, Jt: 0, Jf: 1},
		ret(unix.SECCOMP_RET_KILL_PROCESS),
	}

	supervise := fail(unix.EPERM)
	if supervisor {
		supervise = ret(unix.SECCOMP_RET_USER_NOTIF)
	}
	f.on(supervise, arch.supervised()...)
	f.on(fail(unix.EOPNOTSUPP), attributeCalls...)
	f.on(fail(unix.ENOSYS), unavailableCalls...)
	f.on(fail(unix.ENOSYS), arch.denied...)
	// EndSession relies on the session. This tells programs that they have a new
	// one, since they usually only want to be independent of the terminal.
	f.on(fail(0), unix.SYS_SETSID)

	// Zero is the process itself.
	for call, arg := range processCalls {
		f.onArg(call, arg, all, []uint32{0}, allow, fail(unix.EPERM))
	}
	if !signals {
		f.on(supervise, signalCalls...)
		// Files can be used to send signals too.
		f.on(fail(unix.EPERM), unix.SYS_PIDFD_SEND_SIGNAL)
		for _, call := range arch.fcntl {
			f.onArg(call, 1, all, []uint32{unix.F_SETOWN, unix.F_SETOWN_EX}, fail(unix.EPERM), allow)
		}
		f.onArg(unix.SYS_IOCTL, 1, all, []uint32{fioSetOwn, unix.SIOCSPGRP}, fail(unix.EPERM), allow)
	}

	// Pairs are for communication within the command, except that those which are
	// not connected for good could be used for any other socket. The other bits are
	// for SOCK_CLOEXEC and the like.
	f.onArg(unix.SYS_SOCKETPAIR, 1, 0xf, []uint32{unix.SOCK_STREAM, unix.SOCK_SEQPACKET}, allow, fail(unix.EACCES))
	if arch.socketcall != 0 {
		// What it is about is not visible, but programs only need it for kernels
		// that are too old for the sandbox.
		const socket, socketpair = 1, 8
		f.onArg(arch.socketcall, 0, all, []uint32{socket, socketpair}, fail(unix.EACCES), allow)
	}
	if network {
		// Unix sockets are not part of it. They belong to services of the system,
		// some of which, like Docker, give full access to it.
		f.onArg(unix.SYS_SOCKET, 0, all, []uint32{unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK}, allow, fail(unix.EACCES))
	} else {
		f.on(fail(unix.EACCES), unix.SYS_SOCKET)
	}
	return append(f, allow)
}

// filterCalls restricts the system calls of the current thread, and of what it
// executes. It hands the supervised ones over to the server through socket. This
// needs no_new_privs.
func filterCalls(socket int, network, signals bool) error {
	arch, ok := architectures[runtime.GOARCH]
	if !ok {
		return ErrUnavailable
	}

	listener, err := installFilter(callFilter(arch, true, network, signals), unix.SECCOMP_FILTER_FLAG_NEW_LISTENER)
	if errors.Is(err, unix.EBUSY) {
		// There can only be one, and whatever runs the server has it already.
		_, err = installFilter(callFilter(arch, false, network, signals), 0)
		return err
	}
	if err != nil {
		return err
	}
	if err := unix.Sendmsg(socket, []byte{0}, unix.UnixRights(listener), nil, 0); err != nil {
		return fmt.Errorf("supervisor: %w", err)
	}
	return unix.Close(listener)
}

func installFilter(filter []unix.SockFilter, flags uintptr) (listener int, err error) {
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	fd, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return -1, fmt.Errorf("seccomp: %w", errno)
	}
	return int(fd), nil
}
