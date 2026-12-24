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
	denied               []uint32 // lchown and chown with 16-bit IDs
}

var architectures = map[string]architecture{
	"amd64":   {audit: unix.AUDIT_ARCH_X86_64, chmod: 90, chown: 92, lchown: 94},
	"386":     {audit: unix.AUDIT_ARCH_I386, chmod: 15, chown: 212, lchown: 198, socketcall: 102, denied: []uint32{16, 182}},
	"arm":     {audit: unix.AUDIT_ARCH_ARM, chmod: 15, chown: 212, lchown: 198, denied: []uint32{16, 182}},
	"arm64":   {audit: unix.AUDIT_ARCH_AARCH64},
	"riscv64": {audit: unix.AUDIT_ARCH_RISCV64},
	"loong64": {audit: unix.AUDIT_ARCH_LOONGARCH64},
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

// signalCalls are denied if Landlock cannot restrict them to the command, which
// would be able to stop the server.
var signalCalls = []uint32{
	unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_TGKILL, unix.SYS_PIDFD_SEND_SIGNAL,
	unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
}

// The offsets in struct seccomp_data, which the filter gets.
const (
	callOffset = 0
	archOffset = 4
	argsOffset = 16
)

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

// callFilter returns the program that decides on every system call. Without a
// supervisor, those meant for it fail.
func callFilter(arch architecture, supervisor, network, signals bool) []unix.SockFilter {
	filter := []unix.SockFilter{
		// The numbers are different ones for programs of another architecture.
		load(archOffset),
		ifEqual(arch.audit, 1, 0),
		ret(unix.SECCOMP_RET_KILL_PROCESS),
		load(callOffset),
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32Bit, Jt: 0, Jf: 1},
		ret(unix.SECCOMP_RET_KILL_PROCESS),
	}
	on := func(action unix.SockFilter, calls ...uint32) {
		for _, call := range calls {
			filter = append(filter, ifEqual(call, 0, 1), action)
		}
	}

	if supervisor {
		on(ret(unix.SECCOMP_RET_USER_NOTIF), arch.supervised()...)
	} else {
		on(fail(unix.EPERM), arch.supervised()...)
	}
	on(fail(unix.EOPNOTSUPP), attributeCalls...)
	// This performs other system calls without passing the filter.
	on(fail(unix.ENOSYS), unix.SYS_IO_URING_SETUP)
	on(fail(unix.ENOSYS), arch.denied...)
	if !signals {
		on(fail(unix.EPERM), signalCalls...)
	}

	// Pairs are for communication within the command, except that those which are
	// not connected for good could be used for any other socket.
	filter = append(filter,
		ifEqual(unix.SYS_SOCKETPAIR, 0, 6),
		loadArg(1),
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf}, // without SOCK_CLOEXEC etc.
		ifEqual(unix.SOCK_STREAM, 2, 0),
		ifEqual(unix.SOCK_SEQPACKET, 1, 0),
		fail(unix.EACCES),
		ret(unix.SECCOMP_RET_ALLOW),
	)

	if arch.socketcall != 0 {
		// What it is about is not visible, but programs only need it for kernels
		// that are too old for the sandbox.
		const socket, socketpair = 1, 8
		filter = append(filter,
			ifEqual(arch.socketcall, 0, 5),
			loadArg(0),
			ifEqual(socket, 1, 0),
			ifEqual(socketpair, 0, 1),
			fail(unix.EACCES),
			ret(unix.SECCOMP_RET_ALLOW),
		)
	}

	if network {
		// Unix sockets are not part of it. They belong to services of the system,
		// some of which, like Docker, give full access to it.
		filter = append(filter,
			ifEqual(unix.SYS_SOCKET, 0, 6),
			loadArg(0),
			ifEqual(unix.AF_INET, 3, 0),
			ifEqual(unix.AF_INET6, 2, 0),
			ifEqual(unix.AF_NETLINK, 1, 0),
			fail(unix.EACCES),
			ret(unix.SECCOMP_RET_ALLOW),
		)
	} else {
		on(fail(unix.EACCES), unix.SYS_SOCKET)
	}
	return append(filter, ret(unix.SECCOMP_RET_ALLOW))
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
