package auth

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// writeHookScript writes a POSIX shell script to a temp file and returns its
// path, marking it executable.
func writeHookScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatalf("failed to write hook script: %v", err)
	}
	return path
}

// TestRunCommandNoCredentialInjection ensures that attacker-controlled
// credentials submitted at the unauthenticated login endpoint cannot be
// injected into the hook command string. Credentials must only ever reach the
// hook through the USERNAME/PASSWORD environment variables, never via string
// substitution into the command itself (CWE-78/CWE-88).
func TestRunCommandNoCredentialInjection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell")
	}

	marker := filepath.Join(t.TempDir(), "pwned")

	// The hook simply blocks. If the credential were ever interpolated into the
	// command string and evaluated by a shell, the embedded `touch` would
	// create the marker file.
	script := writeHookScript(t, "echo hook.action=block\n")

	a := &HookAuth{
		Command: script,
		Cred: hookCred{
			Username: `"; touch ` + marker + `; #`,
			Password: `$(touch ` + marker + `)`,
		},
	}

	action, err := a.RunCommand()
	if err != nil {
		t.Fatalf("RunCommand returned error: %v", err)
	}
	if action != "block" {
		t.Fatalf("expected action %q, got %q", "block", action)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("credential injection executed: marker file %q was created", marker)
	}
}

// TestRunCommandReceivesCredentialsViaEnv verifies the supported contract: the
// hook receives credentials through the USERNAME and PASSWORD environment
// variables.
func TestRunCommandReceivesCredentialsViaEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell")
	}

	script := writeHookScript(t, `if [ "$USERNAME" = alice ] && [ "$PASSWORD" = secret ]; then
  echo hook.action=auth
else
  echo hook.action=block
fi
`)

	a := &HookAuth{
		Command: script,
		Cred: hookCred{
			Username: "alice",
			Password: "secret",
		},
	}

	action, err := a.RunCommand()
	if err != nil {
		t.Fatalf("RunCommand returned error: %v", err)
	}
	if action != "auth" {
		t.Fatalf("expected action %q, got %q", "auth", action)
	}
}

// newHookAuth builds a HookAuth for a freshly provisioned user with the given
// parsed hook fields (hook.action=auth is added automatically).
func newHookAuth(store *mockUserStore, s *settings.Settings, srv *settings.Server, username string, fields map[string]string) *HookAuth {
	fields["hook.action"] = "auth"
	return &HookAuth{
		Users:    store,
		Settings: s,
		Server:   srv,
		Cred:     hookCred{Username: username, Password: "a-strong-password"},
		Fields:   hookFields{Values: fields},
	}
}

// With CreateUserDir enabled and no explicit scope from the hook, a provisioned
// hook user must receive its own home directory rather than the server root.
func TestHookSaveUserCreateUserDirIsolatesScope(t *testing.T) {
	t.Parallel()

	store := &mockUserStore{users: make(map[string]*users.User)}
	srv := &settings.Server{Root: t.TempDir()}
	s := &settings.Settings{
		Key:              []byte("key"),
		CreateUserDir:    true,
		UserHomeBasePath: "/users",
		Defaults: settings.UserDefaults{
			Scope: ".",
			Perm:  users.Permissions{Create: true},
		},
	}

	u, err := newHookAuth(store, s, srv, "alice", map[string]string{}).SaveUser()
	if err != nil {
		t.Fatalf("SaveUser error: %v", err)
	}
	if u.Scope != "/users/alice" {
		t.Errorf("hook user without explicit scope: expected /users/alice, got %q", u.Scope)
	}
}

// A scope explicitly returned by the hook takes precedence over the automatic
// per-user home directory derivation.
func TestHookSaveUserRespectsExplicitScope(t *testing.T) {
	t.Parallel()

	store := &mockUserStore{users: make(map[string]*users.User)}
	srv := &settings.Server{Root: t.TempDir()}
	s := &settings.Settings{
		Key:              []byte("key"),
		CreateUserDir:    true,
		UserHomeBasePath: "/users",
		Defaults: settings.UserDefaults{
			Scope: ".",
			Perm:  users.Permissions{Create: true},
		},
	}

	u, err := newHookAuth(store, s, srv, "teamlead", map[string]string{"user.scope": "/shared/team"}).SaveUser()
	if err != nil {
		t.Fatalf("SaveUser error: %v", err)
	}
	if u.Scope != "/shared/team" {
		t.Errorf("explicit hook scope should win, got %q", u.Scope)
	}
}

// The hook cannot return rules, so a login must not touch those of the user.
// They used to be dropped by any login that updated the user, which gave access
// to all the paths an administrator had denied.
func TestHookSaveUserKeepsOtherSettings(t *testing.T) {
	t.Parallel()

	denied := rules.Rule{Path: "/private"}
	for name, fields := range map[string]map[string]string{
		"fields":           {"user.locale": "es"},
		"changed password": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := &mockUserStore{users: map[string]*users.User{"alice": {
				ID:             1,
				Username:       "alice",
				Password:       "not the hash of the password",
				Scope:          "/alice",
				Rules:          []rules.Rule{denied},
				AceEditorTheme: "monokai",
			}}}
			u, err := newHookAuth(store, &settings.Settings{}, &settings.Server{}, "alice", fields).SaveUser()
			if err != nil {
				t.Fatalf("SaveUser error: %v", err)
			}
			if len(u.Rules) != 1 || u.Rules[0] != denied {
				t.Errorf("VULNERABLE: rules = %v, want %v", u.Rules, denied)
			}
			if u.AceEditorTheme != "monokai" {
				t.Errorf("editor theme = %q, want monokai", u.AceEditorTheme)
			}
		})
	}
}

// Users provisioned by a hook must not get administrator or execution rights
// from the defaults, like those created via signup or proxy auth, but only when
// the hook grants them.
func TestHookSaveUserRestrictsDefaults(t *testing.T) {
	t.Parallel()

	s := &settings.Settings{Defaults: settings.UserDefaults{
		Locale:         "es",
		AceEditorTheme: "monokai",
		Perm:           users.Permissions{Admin: true, Execute: true, Create: true},
		Commands:       []string{"id"},
	}}
	testCases := map[string]struct {
		fields   map[string]string
		perm     users.Permissions
		commands []string
	}{
		"defaults": {map[string]string{}, users.Permissions{Create: true}, []string{}},
		"execution granted by the hook": {
			map[string]string{"user.perm.execute": "true", "user.commands": "git ls"},
			users.Permissions{Create: true, Execute: true}, []string{"git", "ls"},
		},
		"administrator granted by the hook": {
			map[string]string{"user.perm.admin": "true"},
			users.Permissions{Admin: true, Execute: true, Create: true, Rename: true, Modify: true, Delete: true, Share: true, Download: true},
			[]string{},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := &mockUserStore{users: make(map[string]*users.User)}
			u, err := newHookAuth(store, s, &settings.Server{Root: t.TempDir()}, "alice", tc.fields).SaveUser()
			if err != nil {
				t.Fatalf("SaveUser error: %v", err)
			}
			if u.Perm != tc.perm {
				t.Errorf("VULNERABLE: permissions = %+v, want %+v", u.Perm, tc.perm)
			}
			if !slices.Equal(u.Commands, tc.commands) {
				t.Errorf("VULNERABLE: commands = %v, want %v", u.Commands, tc.commands)
			}
			if u.Locale != "es" || u.AceEditorTheme != "monokai" {
				t.Errorf("other defaults were not applied: %+v", u)
			}
		})
	}
}

// When the hook passes the decision on, looking up a name that does not exist
// has to take as long as checking a wrong password, or the response time tells
// which names do.
func TestHookPassDoesNotRevealUsernames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell")
	}

	hash, err := users.HashPwd("right")
	if err != nil {
		t.Fatal(err)
	}
	store := &mockUserStore{users: map[string]*users.User{"alice": {Username: "alice", Password: hash}}}
	script := writeHookScript(t, "echo hook.action=pass\n")

	login := func(username, password string) (*users.User, time.Duration, error) {
		body := `{"username":"` + username + `","password":"` + password + `"}`
		req, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		start := time.Now()
		u, err := (&HookAuth{Command: script}).Auth(req, store, &settings.Settings{}, &settings.Server{})
		return u, time.Since(start), err
	}

	if u, _, err := login("alice", "right"); err != nil || u.Username != "alice" {
		t.Errorf("valid login = %v, %v", u, err)
	}

	// Compare the fastest of a few, which is the least affected by other load.
	fastest := func(username string) time.Duration {
		best := time.Hour
		for range 5 {
			_, elapsed, err := login(username, "wrong")
			if !errors.Is(err, os.ErrPermission) {
				t.Errorf("error for %s = %v, want %v", username, err, os.ErrPermission)
			}
			best = min(best, elapsed)
		}
		return best
	}
	known, unknown := fastest("alice"), fastest("bob")
	if unknown < known/2 {
		t.Errorf("VULNERABLE: an unknown name takes %v, a known one %v", unknown, known)
	}
}
