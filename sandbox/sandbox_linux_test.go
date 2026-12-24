package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

	// Signals are only covered since version 6.
	version, _, _ := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if out := run(t, o, fmt.Sprintf("kill -0 %d && echo SUCCEEDED", os.Getpid())); version >= 6 && strings.Contains(out, "SUCCEEDED") {
		t.Error("VULNERABLE: the server can be killed")
	}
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
