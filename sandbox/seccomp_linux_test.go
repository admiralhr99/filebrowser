package sandbox

import (
	"runtime"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// runFilter does what the kernel does with a filter for a system call.
func runFilter(t *testing.T, filter []unix.SockFilter, arch, call uint32, args ...uint32) uint32 {
	t.Helper()
	data := map[uint32]uint32{callOffset: call, archOffset: arch}
	for i, arg := range args {
		data[argsOffset+8*uint32(i)] = arg
	}

	var a uint32
	for pc := 0; pc < len(filter); pc++ {
		switch f := filter[pc]; f.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			a = data[f.K]
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			a &= f.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if a == f.K {
				pc += int(f.Jt)
			} else {
				pc += int(f.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			if a >= f.K {
				pc += int(f.Jt)
			} else {
				pc += int(f.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return f.K
		default:
			t.Fatalf("unknown instruction %#x", f.Code)
		}
	}
	t.Fatal("the filter does not end")
	return 0
}

func TestCallFilter(t *testing.T) {
	const (
		allow     = unix.SECCOMP_RET_ALLOW
		kill      = unix.SECCOMP_RET_KILL_PROCESS
		supervise = unix.SECCOMP_RET_USER_NOTIF
	)
	fails := func(errno unix.Errno) uint32 { return unix.SECCOMP_RET_ERRNO | uint32(errno) }

	arch, ok := architectures[runtime.GOARCH]
	if !ok {
		t.Skip("not supported on this architecture")
	}
	for _, options := range []struct{ supervisor, network, signals bool }{
		{true, false, true}, {true, true, true}, {false, false, true}, {true, false, false},
	} {
		filter := callFilter(arch, options.supervisor, options.network, options.signals)
		check := func(what string, want, call uint32, args ...uint32) {
			t.Helper()
			if got := runFilter(t, filter, arch.audit, call, args...); got != want {
				t.Errorf("%+v: %s = %#x, want %#x", options, what, got, want)
			}
		}
		when := func(condition bool, yes, no uint32) uint32 {
			if condition {
				return yes
			}
			return no
		}

		if got := runFilter(t, filter, arch.audit+1, unix.SYS_READ); got != kill {
			t.Errorf("another architecture = %#x", got)
		}
		check("x32", kill, x32Bit|unix.SYS_READ)
		check("new session", fails(0), unix.SYS_SETSID)
		for _, call := range []uint32{unix.SYS_READ, unix.SYS_OPENAT, unix.SYS_EXECVE, unix.SYS_FCHMOD, unix.SYS_FCHOWN, unix.SYS_FSETXATTR} {
			check("ordinary call", allow, call)
		}

		mode := when(options.supervisor, supervise, fails(unix.EPERM))
		for _, call := range arch.supervised() {
			check("mode or owner", mode, call)
		}
		for _, call := range attributeCalls {
			check("attribute", fails(unix.EOPNOTSUPP), call)
		}
		for _, call := range append(slices.Clone(unavailableCalls), arch.denied...) {
			check("denied call", fails(unix.ENOSYS), call)
		}
		for _, call := range signalCalls {
			check("signal", when(options.signals, allow, mode), call)
		}

		for call, arg := range processCalls {
			args := make([]uint32, arg+1)
			check("own process", allow, call, args...)
			args[arg] = 1234
			check("other process", fails(unix.EPERM), call, args...)
		}
		for _, call := range arch.fcntl {
			check("fcntl", allow, call, 3, unix.F_GETFL)
			check("fcntl", when(options.signals, allow, fails(unix.EPERM)), call, 3, unix.F_SETOWN)
			check("fcntl", when(options.signals, allow, fails(unix.EPERM)), call, 3, unix.F_SETOWN_EX)
		}
		check("ioctl", allow, unix.SYS_IOCTL, 3, unix.TIOCGWINSZ)
		check("ioctl", when(options.signals, allow, fails(unix.EPERM)), unix.SYS_IOCTL, 3, fioSetOwn)
		if arch.socketcall != 0 {
			const socket, connect, socketpair, sendmsg = 1, 3, 8, 16
			check("socketcall", fails(unix.EACCES), arch.socketcall, socket)
			check("socketcall", fails(unix.EACCES), arch.socketcall, socketpair)
			check("socketcall", allow, arch.socketcall, connect)
			check("socketcall", allow, arch.socketcall, sendmsg)
		}
		for _, domain := range []uint32{unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK} {
			check("network", when(options.network, allow, fails(unix.EACCES)), unix.SYS_SOCKET, domain, unix.SOCK_STREAM)
		}
		for _, domain := range []uint32{unix.AF_UNIX, unix.AF_PACKET, unix.AF_VSOCK, unix.AF_ALG} {
			check("other socket", fails(unix.EACCES), unix.SYS_SOCKET, domain, unix.SOCK_STREAM)
		}
		for kind, want := range map[uint32]uint32{
			unix.SOCK_STREAM: allow, unix.SOCK_STREAM | unix.SOCK_CLOEXEC: allow, unix.SOCK_SEQPACKET: allow,
			unix.SOCK_DGRAM: fails(unix.EACCES), unix.SOCK_DGRAM | unix.SOCK_NONBLOCK: fails(unix.EACCES), unix.SOCK_RAW: fails(unix.EACCES),
		} {
			check("socket pair", want, unix.SYS_SOCKETPAIR, unix.AF_UNIX, kind)
		}
	}
}
