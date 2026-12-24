package sandbox

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// run runs a script in the sandbox and returns its output.
func run(t *testing.T, o Options, script string) string {
	t.Helper()
	return runCommand(t, o, "sh", "-c", script)
}

func runCommand(t *testing.T, o Options, name string, args ...string) string {
	t.Helper()
	cmd, cleanup, err := Command(o, name, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	out, _ := cmd.CombinedOutput()
	return strings.TrimSpace(string(out))
}

func newScope(t *testing.T) (scope, outside string) {
	t.Helper()
	if err := Supported(); err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	scope = filepath.Join(root, "scope")
	outside = filepath.Join(root, "outside")
	for _, dir := range []string{scope, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "file"), []byte("content of "+filepath.Base(dir)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(scope, "link")); err != nil {
		t.Fatal(err)
	}
	return scope, outside
}

// Regression for GHSA-hc8f-m8g5-8362: commands had access to all files.
func TestCommandsAreConfinedToScope(t *testing.T) {
	scope, outside := newScope(t)

	for name, script := range map[string]string{
		"read":               "cat ../outside/file",
		"read absolute path": "cat " + outside + "/file",
		"read link":          "cat link/file",
		"read by child":      "sh -c 'exec sh -c \"cat ../outside/file\"'",
		"read by background": "cat ../outside/file & wait $!",
		"read own root":      "cat /proc/self/root" + outside + "/file",
		"list":               "ls ../outside",
		"write":              "echo x > ../outside/file",
		"append":             "echo x >> ../outside/file",
		"create":             "echo x > ../outside/new",
		"create directory":   "mkdir ../outside/new",
		"create link":        "ln -s file ../outside/new",
		"delete":             "rm -f ../outside/file",
		"truncate":           "truncate -s 0 ../outside/file",
		"move in":            "mv ../outside/file moved",
		"move out":           "mv file ../outside/new",
		"hard link in":       "ln ../outside/file linked",
		"hard link out":      "ln file ../outside/new",
	} {
		t.Run(name, func(t *testing.T) {
			out := run(t, Options{Scope: scope, Dir: scope}, script+" && echo SUCCEEDED")
			if strings.Contains(out, "SUCCEEDED") || strings.Contains(out, "content of outside") {
				t.Errorf("VULNERABLE: output = %q", out)
			}
			if content, err := os.ReadFile(filepath.Join(outside, "file")); string(content) != "content of outside" {
				t.Errorf("VULNERABLE: file outside of the scope = %q, %v", content, err)
			}
			if _, err := os.Lstat(filepath.Join(outside, "new")); err == nil {
				t.Error("VULNERABLE: created something outside of the scope")
			}
		})
	}
}

func TestCommandsWorkWithinScope(t *testing.T) {
	scope, _ := newScope(t)
	sub := filepath.Join(scope, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	for script, want := range map[string]string{
		"cat ../file; pwd":                                                "content of scope" + sub,
		"mkdir a && echo x > a/b && mv a c && ls c":                       "b",
		"mkdir d && echo y > d/f && ln d/f e && rm d/f; cat e":            "y",
		"mv ../file . && mv file .. && ls ../file":                        "../file",
		"echo a b | tr a c > /dev/null; echo $?":                          "0",
		"echo z > $TMPDIR/t && cat $HOME/t":                               "z",
		"printf '#!/bin/sh\necho \"$1\"' > s && chmod +x s && ./s 'a  b'": "a  b",
		"exit 0": "",
	} {
		if out := run(t, Options{Scope: scope, Dir: sub}, script); out != want {
			t.Errorf("%s: output = %q, want %q", script, out, want)
		}
	}
}

func TestCommandsGetNoSecretsOrPrivileges(t *testing.T) {
	scope, _ := newScope(t)
	t.Setenv("FB_PASSWORD", "secret")
	t.Setenv("LC_ALL", "C")
	o := Options{Scope: scope, Dir: scope}

	if out := run(t, o, "env"); strings.Contains(out, "secret") || !strings.Contains(out, "LC_ALL=C") || !strings.Contains(out, "PATH=") {
		t.Errorf("environment = %q", out)
	}
	if out := run(t, o, fmt.Sprintf("cat /proc/%d/environ", os.Getpid())); !strings.Contains(out, "denied") {
		t.Errorf("VULNERABLE: environment of the server = %q", out)
	}
	if out := runCommand(t, o, "grep", "NoNewPrivs", "/proc/self/status"); !strings.HasSuffix(out, "\t1") {
		t.Errorf("setuid programs can be used: %q", out)
	}

	const allowed = 1<<unix.CAP_CHOWN | 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH | 1<<unix.CAP_FOWNER | 1<<unix.CAP_FSETID
	var capabilities uint64
	if _, err := fmt.Sscanf(runCommand(t, o, "grep", "CapEff", "/proc/self/status"), "CapEff: %x", &capabilities); err != nil || capabilities&^allowed != 0 {
		t.Errorf("capabilities = %x, %v", capabilities, err)
	}

	if out := run(t, o, fmt.Sprintf("kill -0 %d && echo SUCCEEDED", os.Getpid())); strings.Contains(out, "SUCCEEDED") {
		t.Error("VULNERABLE: the server can be killed")
	}
}

// Regression for GHSA-hc8f-m8g5-8362: changing the mode or owner of a file was
// possible regardless of where it is.
func TestCommandsChangeModeOnlyInScope(t *testing.T) {
	scope, outside := newScope(t)
	o := Options{Scope: scope, Dir: scope}
	if err := os.Symlink("file", filepath.Join(scope, "own")); err != nil {
		t.Fatal(err)
	}

	for name, script := range map[string]string{
		"mode":                 "chmod 600 ../outside/file",
		"mode of absolute":     "chmod 600 " + outside + "/file",
		"mode of link":         "chmod 600 link/file",
		"mode of directory":    "chmod 700 ../outside",
		"mode of own root":     "chmod 600 /proc/self/root" + outside + "/file",
		"mode by proc":         "chmod 600 /proc/self/cwd/../outside/file",
		"owner":                "chown 65534:65534 ../outside/file",
		"owner of link itself": "chown -h 65534:65534 ../outside/file",
	} {
		if out := run(t, o, script+" && echo SUCCEEDED"); strings.Contains(out, "SUCCEEDED") {
			t.Errorf("VULNERABLE: %s: output = %q", name, out)
		}
	}
	for path, mode := range map[string]os.FileMode{outside: 0o755, filepath.Join(outside, "file"): 0o644} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode || int(info.Sys().(*syscall.Stat_t).Uid) != os.Getuid() {
			t.Errorf("VULNERABLE: %s was changed: %v", path, info.Mode())
		}
	}

	owner := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	for script, want := range map[string]string{
		"chmod 600 file && stat -c %a file":                                         "600",
		"chmod 640 " + scope + "/file && stat -c %a file":                           "640",
		"chmod 604 own && stat -c %a file":                                          "604",
		"mkdir -p a/b && chmod -R 700 a && cd a && chmod 711 b && stat -c %a . b":   "700\n711",
		"touch $HOME/f && chmod 400 $HOME/f && stat -c %a $HOME/f":                  "400",
		"chown " + owner + " file && chown -h " + owner + " own && echo ok":         "ok",
		"exec 3<file; chmod 611 /proc/self/fd/3 && stat -c %a file":                 "611",
		"exec 3<file; chmod 612 /dev/fd/3 && stat -c %a file":                       "612",
		"for i in 1 2 3 4 5 6 7 8; do chmod 70$((i%8)) file & done; wait; echo ok":  "ok",
		"chmod 600 missing 2>&1 | grep -o 'No such file or directory' || echo none": "No such file or directory",
	} {
		if out := run(t, o, script); out != want {
			t.Errorf("%s: output = %q, want %q", script, out, want)
		}
	}
}

// Regression for GHSA-hc8f-m8g5-8362: services that are only available on the
// server could be used, such as Docker or File Browser itself with the header of
// a trusted proxy. A command could also stop the server with a limit, and tell
// the names of the files that other users work with.
func TestCommandsAreSeparatedFromSystem(t *testing.T) {
	scope, outside := newScope(t)
	if runtime.GOARCH == "386" {
		t.Skip("Go uses socketcall there, which cannot be used for new sockets at all")
	}

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	path := filepath.Join(outside, "socket")
	socket, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	probe := func(network bool) string {
		o := Options{Scope: scope, Dir: scope, Network: network}
		return runCommand(t, o, self, "-test.run=^TestSystemProbe$", "-test.v", "--", tcp.Addr().String(), path)
	}

	const denied = "permission denied"
	want := map[string]string{
		"unix": denied, "pair": denied, "connected pair": "ok",
		"io_uring": "function not implemented", "inotify": "function not implemented",
		"own limit": "ok", "limit of the server": "operation not permitted",
	}
	for network, tcp := range map[bool]string{false: denied, true: "ok"} {
		want["tcp"] = tcp
		out := probe(network)
		for name, result := range want {
			if !strings.Contains(out, "<"+name+": "+result+">") {
				t.Errorf("network = %t: %s is not %q: %s", network, name, result, out)
			}
		}
	}
}

// TestSystemProbe is what TestCommandsAreSeparatedFromSystem runs in the sandbox.
func TestSystemProbe(t *testing.T) {
	if flag.NArg() != 2 {
		t.Skip("only for TestCommandsAreSeparatedFromSystem")
	}
	report := func(name string, err error) {
		result := "ok"
		var errno syscall.Errno
		if errors.As(err, &errno) {
			result = errno.Error()
		} else if err != nil {
			result = err.Error()
		}
		fmt.Printf("<%s: %s>\n", name, result)
	}

	conn, err := net.Dial("tcp", flag.Arg(0))
	if err == nil {
		_ = conn.Close()
	}
	report("tcp", err)
	_, err = unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	report("unix", err)
	// The other end of such a pair can be replaced by any socket.
	_, err = unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	report("pair", err)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	report("connected pair", err)
	if err == nil && unix.Connect(pair[0], &unix.SockaddrUnix{Name: flag.Arg(1)}) == nil {
		t.Error("VULNERABLE: a connected pair can be used for another socket")
	}
	_, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0)
	report("io_uring", errno)

	_, err = unix.InotifyInit1(unix.IN_CLOEXEC)
	report("inotify", err)
	var limit unix.Rlimit
	if err := unix.Prlimit(0, unix.RLIMIT_CORE, nil, &limit); err != nil {
		t.Fatal(err)
	}
	report("own limit", unix.Prlimit(0, unix.RLIMIT_CORE, &limit, nil))
	report("limit of the server", unix.Prlimit(os.Getppid(), unix.RLIMIT_CORE, &limit, nil))
}

func TestCommandDeletesTemporaryFiles(t *testing.T) {
	scope, _ := newScope(t)
	t.Setenv("TMPDIR", t.TempDir())

	run(t, Options{Scope: scope, Dir: scope}, "echo x > $HOME/file")
	if left, err := os.ReadDir(os.TempDir()); err != nil || len(left) != 0 {
		t.Errorf("temporary files = %v, %v", left, err)
	}
}

func TestCommandErrors(t *testing.T) {
	scope, _ := newScope(t)

	if _, _, err := Command(Options{Scope: scope, Dir: scope}, "no-such-command"); err == nil {
		t.Error("no error for a command that does not exist")
	}
	if out := run(t, Options{Scope: filepath.Join(scope, "missing"), Dir: scope}, "echo ran"); strings.Contains(out, "ran\n") || !strings.Contains(out, "failed to run") {
		t.Errorf("output with a scope that does not exist = %q", out)
	}
}

func TestWithout(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"bin/a", "local/fb/fb.db", "local/fb/other", "local/bin/b"} {
		p := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("fb/fb.db", filepath.Join(root, "local/link")); err != nil {
		t.Fatal(err)
	}

	for hidden, want := range map[string][]string{
		"/elsewhere":                          {root},
		root + "x/fb.db":                      {root},
		filepath.Join(root, "local/fb/fb.db"): {root + "/bin", root + "/local/bin", root + "/local/fb/other"},
		root:                                  nil,
	} {
		if got, err := without(root, []string{hidden}); err != nil || !slices.Equal(got, want) {
			t.Errorf("without %s = %v (%v), want %v", hidden, got, err, want)
		}
	}
	if got, err := without(filepath.Join(root, "missing"), nil); err != nil || got != nil {
		t.Errorf("missing path = %v, %v", got, err)
	}
}
