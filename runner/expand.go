package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// hookVars are the variables describing the event a hook runs for. Users decide
// what most of them contain, e.g. by naming a file.
type hookVars map[string]string

var hookVarRef = regexp.MustCompile(`\$(?:\{(FILE|SCOPE|TRIGGER|USERNAME|DESTINATION)\}|(FILE|SCOPE|TRIGGER|USERNAME|DESTINATION)\b)`)

// environ returns the variables in the form of os.Environ.
func (v hookVars) environ() []string {
	env := make([]string, 0, len(v))
	for name, value := range v {
		env = append(env, name+"="+value)
	}
	return env
}

// expandArg replaces the variables in an argument that is passed on as it is.
func (v hookVars) expandArg(arg string) string {
	return os.Expand(arg, func(name string) string {
		if value, ok := v[name]; ok {
			return value
		}
		return os.Getenv(name)
	})
}

// expandScript replaces the variables in the code of a script, which a shell
// will parse. It fails for a value that contains anything the shell could take
// for more than text, since there is no way to quote it that works in every
// shell and context. Other variables are left for the shell to expand.
func (v hookVars) expandScript(script, shell string) (string, error) {
	var err error
	script = hookVarRef.ReplaceAllStringFunc(script, func(ref string) string {
		name := strings.Trim(ref, "${}")
		if !isPlainText(v[name], shell) {
			err = fmt.Errorf("the value of $%s is not safe to use in a %s script: %q", name, shell, v[name])
		}
		return v[name]
	})
	return script, err
}

func isPlainText(value, shell string) bool {
	return !strings.ContainsFunc(value, func(r rune) bool {
		switch {
		case unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.So), strings.ContainsRune(" _-./:,+=@", r):
			return false
		case r == '\\':
			// The path separator on Windows, where it is an ordinary character.
			return !slices.Contains(windowsShells, shell)
		default:
			return true
		}
	})
}

var (
	// posixShells read $NAME and ${NAME} from the environment.
	posixShells   = []string{"sh", "ash", "bash", "csh", "dash", "ksh", "mksh", "tcsh", "yash", "zsh"}
	windowsShells = []string{"cmd", "powershell", "pwsh"}
)

// shellName returns the name of the program that path refers to.
func shellName(path string) string {
	name := strings.ToLower(filepath.Base(filepath.ToSlash(path)))
	return strings.TrimSuffix(name, ".exe")
}

// findScript looks for a shell in command that is given a script to run as an
// argument, such as in "sh -c script". It returns the index of the shell and the
// range of arguments that make up the script, or ok = false if there is none.
func findScript(command []string) (shell, start, end int, ok bool) {
	for i, arg := range command {
		name := shellName(arg)
		args := command[i+1:]
		switch {
		case name == "cmd":
			// Everything that follows is joined into a single command line.
			if slices.ContainsFunc(args, isCmdRunOption) {
				return i, i + 1, len(command), true
			}
		case slices.Contains(windowsShells, name):
			// The same goes for PowerShell, unless it runs a script file.
			isFile := slices.ContainsFunc(args, func(arg string) bool {
				const file = "-file"
				return len(arg) > 1 && len(arg) <= len(file) && strings.EqualFold(arg, file[:len(arg)])
			})
			if !isFile {
				return i, i + 1, len(command), true
			}
		case slices.Contains(posixShells, name), name == "fish":
			if n, ok := findScriptArg(args); ok {
				return i, i + 1 + n, i + 2 + n, true
			}
		}
	}
	return 0, 0, 0, false
}

// isCmdRunOption reports whether arg makes cmd.exe run the command that follows.
func isCmdRunOption(arg string) bool {
	return len(arg) > 1 && arg[0] == '/' && strings.ContainsRune("ckrCKR", rune(arg[1]))
}

// findScriptArg returns the index of the script in the arguments of a shell with
// the options of sh: the first operand, provided that there is a -c option.
func findScriptArg(args []string) (index int, ok bool) {
	isScript := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--command":
			isScript = true
		case arg == "--rcfile", arg == "--init-file":
			i++ // skip the value
		case arg == "--":
			return i + 1, isScript && i+1 < len(args)
		case strings.HasPrefix(arg, "--"):
		case len(arg) > 1 && (arg[0] == '-' || arg[0] == '+'):
			if arg[0] == '-' && strings.Contains(arg, "c") {
				isScript = true
			}
			if last := arg[len(arg)-1]; last == 'o' || last == 'O' {
				i++ // skip the value
			}
		default:
			return i, isScript
		}
	}
	return 0, false
}

// expand replaces the variables in the arguments of command. viaShell tells that
// its last argument is known to be a script, for the shell in the settings.
//
// Values must never become part of a script, or a file could be given a name
// that runs a command. A POSIX shell expands the variables by itself, from its
// environment and without interpreting them, so its script is left as it is.
func (v hookVars) expand(command []string, viaShell bool) error {
	shell, start, end, isScript := findScript(command)
	if viaShell && (!isScript || shell != 0) {
		shell, start, end, isScript = 0, len(command)-1, len(command), true
	}

	name := shellName(command[shell])
	for i := 1; i < len(command); i++ {
		if !isScript || i < start || i >= end {
			command[i] = v.expandArg(command[i])
			continue
		}

		// A shell that is started by another program, e.g. sudo or docker, does
		// not necessarily get to see the environment.
		if shell == 0 && slices.Contains(posixShells, name) {
			continue
		}

		script, err := v.expandScript(command[i], name)
		if err != nil {
			return err
		}
		command[i] = script
	}
	return nil
}
