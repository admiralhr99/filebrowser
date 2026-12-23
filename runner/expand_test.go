package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestExpand(t *testing.T) {
	t.Setenv("FB_TEST", "env")

	const (
		safe  = "/srv/José b.txt"
		quote = "/srv/José's.txt"
		evil  = "/srv/$(id)"
	)
	testCases := map[string]struct {
		file    string
		shell   []string
		command []string
		want    []string // nil when it has to be refused
	}{
		"argument":              {evil, nil, []string{"cp", "$FILE", "${FILE}.bak"}, []string{"cp", evil, evil + ".bak"}},
		"other variables":       {evil, nil, []string{"cp", "$FB_TEST"}, []string{"cp", "env"}},
		"program name":          {evil, nil, []string{"$FILE"}, []string{"$FILE"}},
		"sh -c":                 {evil, nil, []string{"sh", "-c", "echo $FILE"}, []string{"sh", "-c", "echo $FILE"}},
		"sh -c with arguments":  {evil, nil, []string{"sh", "-c", `echo "$1"`, "sh", "$FILE"}, []string{"sh", "-c", `echo "$1"`, "sh", evil}},
		"sh with a script file": {evil, nil, []string{"sh", "hook.sh", "$FILE", "-c", "$FILE"}, []string{"sh", "hook.sh", evil, "-c", evil}},
		"bash with more options": {evil, nil, []string{"/bin/bash", "-eo", "pipefail", "-c", "echo $FILE"},
			[]string{"/bin/bash", "-eo", "pipefail", "-c", "echo $FILE"}},
		"bash with a startup file": {evil, nil, []string{"bash", "--rcfile", "x", "-ic", "--", "echo $FILE"},
			[]string{"bash", "--rcfile", "x", "-ic", "--", "echo $FILE"}},

		// These shells do not see the variables, or not under that name.
		"sudo sh -c, safe": {safe, nil, []string{"sudo", "sh", "-c", "cp '$FILE' x; $FB_TEST"},
			[]string{"sudo", "sh", "-c", "cp '" + safe + "' x; $FB_TEST"}},
		"sudo sh -c, unsafe": {evil, nil, []string{"sudo", "sh", "-c", "cp $FILE x"}, nil},
		"sudo sh -c, quote":  {quote, nil, []string{"sudo", "sh", "-c", "cp '$FILE' x"}, nil},
		"fish, unsafe":       {evil, nil, []string{"fish", "-c", "cp $FILE x"}, nil},
		"cmd, safe":          {`C:\srv\a b.txt`, nil, []string{"cmd.exe", "/c", "copy", "$FILE"}, []string{"cmd.exe", "/c", "copy", `C:\srv\a b.txt`}},
		"cmd, unsafe":        {`C:\srv\a&calc`, nil, []string{"C:/Windows/CMD.EXE", "/C", "copy", "$FILE"}, nil},
		"cmd as an argument": {evil, nil, []string{"docker", "exec", "cmd", "$FILE"}, []string{"docker", "exec", "cmd", evil}},
		"powershell, native": {evil, nil, []string{"powershell", "-Command", "echo $env:FILE"}, []string{"powershell", "-Command", "echo $env:FILE"}},
		"powershell, unsafe": {`C:\srv\a;calc`, nil, []string{"pwsh", "echo $FILE"}, nil},
		"powershell, quotes": {`C:\srv\a’;calc;‘`, nil, []string{"pwsh", "echo '$FILE'"}, nil},
		"powershell -File":   {evil, nil, []string{"powershell", "-File", "x.ps1", "$FILE"}, []string{"powershell", "-File", "x.ps1", evil}},

		// With a shell in the settings, which gets the command as it was written.
		"shell setting":          {evil, []string{"/bin/sh", "-c"}, []string{"echo $FILE"}, []string{"/bin/sh", "-c", "echo $FILE"}},
		"unknown shell, safe":    {safe, []string{"xsh", "run"}, []string{"echo $FILE"}, []string{"xsh", "run", "echo " + safe}},
		"unknown shell, unsafe":  {evil, []string{"xsh", "run"}, []string{"echo $FILE"}, nil},
		"indirect shell, unsafe": {evil, []string{"sudo", "sh", "-c"}, []string{"echo $FILE"}, nil},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			command := slices.Concat(tc.shell, tc.command)
			err := hookVars{"FILE": tc.file}.expand(command, len(tc.shell) > 0)
			if tc.want == nil {
				if err == nil {
					t.Errorf("command = %q, want an error", command)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(command, tc.want) {
				t.Errorf("command = %q, want %q", command, tc.want)
			}
		})
	}
}

// Regression for GHSA-jvpw-637p-h3pw: the variables of a hook were replaced in
// the code a shell runs, so that a file name could contain commands.
func TestRunHookDoesNotRunFileNames(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil || runtime.GOOS == osWindows {
		t.Skip("no sh available")
	}

	for name, tc := range map[string]struct {
		shell []string
		hook  string
	}{
		"shell in the settings":    {[]string{"sh", "-c"}, `printf %s "$FILE" > out`},
		"shell in the hook":        {nil, `sh -c 'printf %s "$FILE" > out'`},
		"variable as its argument": {nil, `sh -c 'printf %s "$1" > out' sh $FILE`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)

			r := &Runner{Enabled: true, Settings: &settings.Settings{
				Shell:    tc.shell,
				Commands: map[string][]string{"after_upload": {tc.hook}},
			}}
			user := &users.User{Username: "u", Fs: afero.NewBasePathFs(afero.NewOsFs(), dir)}
			path := `/a"; touch pwned; "$(touch pwned)` + "`touch pwned`"

			if err := r.RunHook(func() error { return nil }, "upload", path, "", user); err != nil {
				t.Error(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Error("VULNERABLE: a command in the file name was run")
			}
			if out, _ := os.ReadFile(filepath.Join(dir, "out")); string(out) != filepath.Join(dir, path) {
				t.Errorf("hook got %q, want %q", out, filepath.Join(dir, path))
			}
		})
	}
}
