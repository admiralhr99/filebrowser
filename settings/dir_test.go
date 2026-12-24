package settings

import (
	"testing"

	"github.com/filebrowser/filebrowser/v2/users"
)

// A user provisioned with CreateUserDir must receive a per-user home directory
// derived from its username, not the default scope which normalizes to the
// server root.
func TestCreateUserHomeDerivesPerUserScope(t *testing.T) {
	s := &Settings{CreateUserDir: true, UserHomeBasePath: "/users"}

	user := &users.User{Username: "alice", Scope: "."}
	derived, err := s.CreateUserHome(user, t.TempDir(), false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !derived {
		t.Error("expected the scope to be reported as derived")
	}
	if user.Scope != "/users/alice" {
		t.Errorf("expected derived scope /users/alice, got %q", user.Scope)
	}
}

// A scope explicitly supplied by the caller (e.g. returned by an auth hook) must
// be preserved instead of being replaced by a derived home directory, and must
// not be reported as derived: it is legitimate for several users to share it.
func TestCreateUserHomePreservesExplicitScope(t *testing.T) {
	s := &Settings{CreateUserDir: true, UserHomeBasePath: "/users"}

	user := &users.User{Username: "alice", Scope: "/custom"}
	derived, err := s.CreateUserHome(user, t.TempDir(), true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if derived {
		t.Error("an explicit scope must not be reported as derived")
	}
	if user.Scope != "/custom" {
		t.Errorf("explicit scope should be preserved, got %q", user.Scope)
	}
}

// Windows ignores the dots at the end of a name, so that "alice." was given the
// directory of alice there, in spite of the check that no two users get the same.
func TestCreateUserHomeIgnoresTrailingDots(t *testing.T) {
	s := &Settings{CreateUserDir: true, UserHomeBasePath: "/users"}
	root := t.TempDir()

	for username, want := range map[string]string{
		"alice.": "/users/alice", "alice...": "/users/alice", "a.lice": "/users/a.lice", ".alice": "/users/.alice",
	} {
		user := &users.User{Username: username}
		if _, err := s.CreateUserHome(user, root, false); err != nil {
			t.Errorf("%q: %v", username, err)
		}
		if user.Scope != want {
			t.Errorf("scope of %q = %q, want %q", username, user.Scope, want)
		}
	}

	for _, username := range []string{".", "...", "-.", " . "} {
		if _, err := s.CreateUserHome(&users.User{Username: username}, root, false); err == nil {
			t.Errorf("%q got a home directory", username)
		}
	}
}
