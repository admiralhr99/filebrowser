package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// helperName is what File Browser is called as to confine itself and then become
// the command. Go cannot run code between fork and exec, and the restrictions
// could not be lifted again from the server.
const helperName = "filebrowser-sandbox"

// supervisorSocket is the number that the first of exec.Cmd.ExtraFiles gets.
const supervisorSocket = 3

// minVersion is the version of Landlock that added LANDLOCK_ACCESS_FS_TRUNCATE.
// Without it, a command would be able to empty any file.
const minVersion = 3

const (
	accessFile = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE |
		unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	accessRead = unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR
	accessRun = accessRead |
		unix.LANDLOCK_ACCESS_FS_EXECUTE
	accessDevice = unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE
	accessChange = accessRun |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE |
		unix.LANDLOCK_ACCESS_FS_REFER |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	accessAll = accessChange |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK
)

// systemPaths can be read by every command. They must not contain any secrets,
// hence only those files of /etc that programs commonly need are listed.
var systemPaths = map[uint64][]string{
	accessRun: {
		"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/libexec",
		"/nix/store", "/gnu/store",
	},
	accessRead: {
		"/etc/ImageMagick-6", "/etc/ImageMagick-7", "/etc/ca-certificates", "/etc/crypto-policies",
		"/etc/fonts", "/etc/gai.conf", "/etc/gitattributes", "/etc/gitconfig", "/etc/group",
		"/etc/host.conf", "/etc/hosts", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
		"/etc/localtime", "/etc/magic", "/etc/mime.types", "/etc/nsswitch.conf", "/etc/os-release",
		"/etc/passwd", "/etc/pki/ca-trust", "/etc/pki/tls/cert.pem", "/etc/pki/tls/certs",
		"/etc/pki/tls/openssl.cnf", "/etc/protocols", "/etc/resolv.conf", "/etc/services",
		"/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/ssl/certs", "/etc/ssl/openssl.cnf",
		"/etc/timezone",
		"/dev/random", "/dev/urandom",
		"/proc/cpuinfo", "/proc/filesystems", "/proc/loadavg", "/proc/meminfo", "/proc/self",
		"/proc/stat", "/proc/uptime", "/proc/version",
	},
	accessDevice: {"/dev/full", "/dev/null", "/dev/zero"},
}

// keptEnv are the variables that are passed on. Others can contain secrets, such
// as the options of the server.
var keptEnv = []string{"PATH", "LANG", "LANGUAGE", "TZ", "TERM"}

func init() {
	if len(os.Args) > 0 && os.Args[0] == helperName {
		// This only returns if it fails.
		fmt.Fprintf(os.Stderr, "failed to run the command: %v\n", confineAndExec(os.Args[1:]))
		os.Exit(126)
	}
}

// Supported returns an error if commands cannot be confined.
func Supported() error {
	if _, ok := architectures[runtime.GOARCH]; !ok {
		return ErrUnavailable
	}
	version, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 || version < minVersion {
		return ErrUnavailable
	}
	return nil
}

// Command returns a command that can only access what o allows. It gets a home
// directory of its own for temporary files, which cleanup deletes.
func Command(o Options, name string, args ...string) (cmd *exec.Cmd, cleanup func(), err error) {
	if err := Supported(); err != nil {
		return nil, nil, err
	}

	if o.Scope, err = filepath.Abs(o.Scope); err != nil {
		return nil, nil, err
	}
	if o.Dir, err = filepath.Abs(o.Dir); err != nil {
		return nil, nil, err
	}

	path := name
	if !strings.Contains(name, "/") {
		if path, err = exec.LookPath(name); err != nil {
			return nil, nil, err
		}
	} else if !filepath.IsAbs(name) {
		path = filepath.Join(o.Dir, name)
	}

	hidden := make([]string, 0, len(o.Hidden))
	for _, p := range o.Hidden {
		if p, err = filepath.Abs(p); err != nil {
			return nil, nil, err
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		hidden = append(hidden, p)
	}

	home, err := os.MkdirTemp("", "filebrowser-command-")
	if err != nil {
		return nil, nil, err
	}

	socket, err := supervise(o.Scope, home)
	if err != nil {
		_ = os.RemoveAll(home)
		return nil, nil, err
	}

	cmd = exec.Command("/proc/self/exe")
	cmd.Dir = o.Dir
	cmd.ExtraFiles = []*os.File{socket}
	cmd.Args = slices.Concat(
		[]string{helperName, o.Scope, home, path, strconv.FormatBool(o.Network), strconv.Itoa(len(hidden))}, hidden,
		[]string{name}, args,
	)
	cmd.Env = []string{"HOME=" + home, "TMPDIR=" + home}
	for _, variable := range os.Environ() {
		key, _, _ := strings.Cut(variable, "=")
		if slices.Contains(keptEnv, key) || strings.HasPrefix(key, "LC_") {
			cmd.Env = append(cmd.Env, variable)
		}
	}
	return cmd, func() { _ = socket.Close(); _ = os.RemoveAll(home) }, nil
}

// confineAndExec takes the arguments that Command passes on.
func confineAndExec(args []string) error {
	if len(args) < 5 {
		return errors.New("missing arguments")
	}
	scope, home, path, network, args := args[0], args[1], args[2], args[3] == "true", args[4:]
	n, err := strconv.Atoi(args[0])
	if err != nil || n < 0 || len(args) < n+2 {
		return errors.New("invalid arguments")
	}
	hidden, args := args[1:n+1], args[n+1:]

	// All of this only applies to the current thread, which exec keeps.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := dropCapabilities(); err != nil {
		return fmt.Errorf("capabilities: %w", err)
	}

	rules, err := newRuleset()
	if err != nil {
		return err
	}
	for _, dir := range []string{scope, home} {
		if err := rules.allow(dir, accessChange); err != nil {
			return err
		}
	}
	for access, paths := range systemPaths {
		for _, p := range paths {
			visible, err := without(p, hidden)
			if err != nil {
				return err
			}
			for _, v := range visible {
				if err := rules.allowSystem(v, access); err != nil {
					return err
				}
			}
		}
	}
	// The administrator allowed this one, wherever it is.
	if err := rules.allow(path, accessRun); err != nil {
		return err
	}
	if err := rules.enforce(); err != nil {
		return err
	}
	if err := filterCalls(supervisorSocket, network, rules.scoped); err != nil {
		return err
	}
	if err := unix.Close(supervisorSocket); err != nil {
		return err
	}

	return &os.PathError{Op: "exec", Path: path, Err: syscall.Exec(path, args, os.Environ())}
}

// dropCapabilities gives up those that are not about ordinary access to files,
// in case that the server runs as root. The command cannot get them back because
// of no_new_privs.
func dropCapabilities() error {
	const kept = 1<<unix.CAP_CHOWN | 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH |
		1<<unix.CAP_FOWNER | 1<<unix.CAP_FSETID

	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return err
	}
	data[0] = unix.CapUserData{Effective: data[0].Effective & kept, Permitted: data[0].Permitted & kept}
	data[1] = unix.CapUserData{}
	return unix.Capset(&header, &data[0])
}

type ruleset struct {
	fd      int
	handled uint64
	scoped  bool // whether signals cannot be sent to other processes
}

func newRuleset() (*ruleset, error) {
	attr := unix.LandlockRulesetAttr{
		Handled_access_fs: accessAll | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV,
		Scoped:            unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL,
	}

	// Leave out what the kernel does not know yet, from the newest to the oldest.
	for _, older := range []func(){
		func() { attr.Handled_access_fs &^= unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX },
		func() { attr.Scoped = 0 },
		func() { attr.Handled_access_fs &^= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV },
		nil,
	} {
		fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
		if errno == 0 {
			return &ruleset{fd: int(fd), handled: attr.Handled_access_fs, scoped: attr.Scoped != 0}, nil
		}
		if older == nil || (errno != unix.EINVAL && errno != unix.E2BIG) {
			return nil, fmt.Errorf("landlock: %w", errno)
		}
		older()
	}
	return nil, ErrUnavailable
}

// allow grants access to path and everything below it.
func (r *ruleset) allow(path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		access &= accessFile
	}

	attr := unix.LandlockPathBeneathAttr{Allowed_access: access & r.handled, Parent_fd: int32(fd)}
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(r.fd),
		unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return &os.PathError{Op: "allow", Path: path, Err: errno}
	}
	return nil
}

// allowSystem is allow for a path that may not exist or be accessible.
func (r *ruleset) allowSystem(path string, access uint64) error {
	err := r.allow(path, access)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return nil
	}
	return err
}

// without returns the paths that together make up path, except for the hidden
// files in it. As rules can only grant access, there is no way to exclude them.
func without(path string, hidden []string) ([]string, error) {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, nil // There is nothing to allow.
	}
	if slices.Contains(hidden, path) {
		return nil, nil
	}
	if !slices.ContainsFunc(hidden, func(h string) bool { return strings.HasPrefix(h, path+"/") }) {
		return []string{path}, nil
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		// Links lead to what either is allowed by itself or should not be.
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		below, err := without(filepath.Join(path, entry.Name()), hidden)
		if err != nil {
			return nil, err
		}
		paths = append(paths, below...)
	}
	return paths, nil
}

func (r *ruleset) enforce() error {
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(r.fd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock: %w", errno)
	}
	return nil
}
