package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

type mockUserStore struct {
	users map[string]*users.User
}

func (m *mockUserStore) Get(_ string, _ bool, id interface{}) (*users.User, error) {
	if v, ok := id.(string); ok {
		if u, ok := m.users[v]; ok {
			return u, nil
		}
	}
	return nil, fberrors.ErrNotExist
}

func (m *mockUserStore) GetByScope(scope string) (*users.User, error) {
	for _, u := range m.users {
		if strings.EqualFold(u.Scope, scope) {
			return u, nil
		}
	}
	return nil, fberrors.ErrNotExist
}

func (m *mockUserStore) Gets(_ string, _ bool) ([]*users.User, error) { return nil, nil }
func (m *mockUserStore) Update(_ *users.User, _ ...string) error      { return nil }
func (m *mockUserStore) Save(user *users.User) error {
	m.users[user.Username] = user
	return nil
}

func (m *mockUserStore) SaveProvisioned(user *users.User, derivedScope bool) error {
	if derivedScope {
		if _, err := m.GetByScope(user.Scope); err == nil {
			return fberrors.ErrExist
		}
	}
	return m.Save(user)
}

func (m *mockUserStore) Delete(_ interface{}) error { return nil }
func (m *mockUserStore) LastUpdate(_ uint) int64    { return 0 }

func TestProxyAuthCreateUserRestrictsDefaults(t *testing.T) {
	t.Parallel()

	store := &mockUserStore{users: make(map[string]*users.User)}
	srv := &settings.Server{Root: t.TempDir()}

	s := &settings.Settings{
		Key:        []byte("key"),
		AuthMethod: MethodProxyAuth,
		Defaults: settings.UserDefaults{
			Perm: users.Permissions{
				Admin:    true,
				Execute:  true,
				Create:   true,
				Rename:   true,
				Modify:   true,
				Delete:   true,
				Share:    true,
				Download: true,
			},
			Commands: []string{"git", "ls", "cat", "id"},
		},
	}

	auth := ProxyAuth{Header: "X-Remote-User"}
	req, _ := http.NewRequest(http.MethodGet, "/", http.NoBody)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Remote-User", "newproxyuser")

	user, err := auth.Auth(req, store, s, srv)
	if err != nil {
		t.Fatalf("Auth() error: %v", err)
	}

	if user.Perm.Admin {
		t.Error("auto-provisioned proxy user should not have Admin permission")
	}
	if user.Perm.Execute {
		t.Error("auto-provisioned proxy user should not have Execute permission")
	}
	if len(user.Commands) != 0 {
		t.Errorf("auto-provisioned proxy user should have empty Commands, got %v", user.Commands)
	}
	if !user.Perm.Create {
		t.Error("auto-provisioned proxy user should retain Create permission from defaults")
	}
}

// With CreateUserDir enabled, two distinct proxy-authenticated users must each
// receive their own home directory instead of both inheriting the server root.
func TestProxyAuthCreateUserDirIsolatesScope(t *testing.T) {
	t.Parallel()

	store := &mockUserStore{users: make(map[string]*users.User)}
	srv := &settings.Server{Root: t.TempDir()}
	s := &settings.Settings{
		Key:              []byte("key"),
		AuthMethod:       MethodProxyAuth,
		CreateUserDir:    true,
		UserHomeBasePath: "/users",
		Defaults: settings.UserDefaults{
			Scope: ".",
			Perm:  users.Permissions{Create: true},
		},
	}

	auth := ProxyAuth{Header: "X-Remote-User"}
	provision := func(name string) *users.User {
		req, _ := http.NewRequest(http.MethodGet, "/", http.NoBody)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Remote-User", name)
		u, err := auth.Auth(req, store, s, srv)
		if err != nil {
			t.Fatalf("Auth(%q) error: %v", name, err)
		}
		return u
	}

	alice := provision("alice")
	bob := provision("bob")

	if alice.Scope == "/" || bob.Scope == "/" {
		t.Fatalf("provisioned users inherited the server root: alice=%q bob=%q", alice.Scope, bob.Scope)
	}
	if alice.Scope == bob.Scope {
		t.Fatalf("distinct users must get distinct scopes, both got %q", alice.Scope)
	}
	if alice.Scope != "/users/alice" {
		t.Errorf("expected /users/alice, got %q", alice.Scope)
	}
}

// Regression for GHSA-xqp3-jq6g-x3qm: the header was accepted from anyone, so
// whoever could connect without going through the proxy became any user.
func TestProxyAuthOnlyTrustsProxies(t *testing.T) {
	t.Parallel()

	unix := &net.UnixAddr{Name: "/run/filebrowser.sock", Net: "unix"}
	tcp := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	proxies := []string{"172.18.0.2", "10.1.0.0/16", "fd00::/8", "not an address"}

	testCases := map[string]struct {
		trusted   []string
		local     net.Addr
		remote    string
		forwarded string
		allowed   bool
	}{
		"local by default":             {nil, tcp, "127.0.0.1:1", "", true},
		"local IPv6 by default":        {nil, tcp, "[::1]:1", "", true},
		"mapped local by default":      {nil, tcp, "[::ffff:127.0.0.1]:1", "", true},
		"private by default":           {nil, tcp, "172.18.0.2:1", "", false},
		"public by default":            {nil, tcp, "203.0.113.1:1", "", false},
		"forged address":               {nil, tcp, "203.0.113.1:1", "127.0.0.1", false},
		"Unix socket":                  {nil, unix, "@", "", true},
		"Unix socket with proxies":     {proxies, unix, "", "", true},
		"no address":                   {nil, tcp, "", "", false},
		"listed address":               {proxies, tcp, "172.18.0.2:1", "", true},
		"mapped listed address":        {proxies, tcp, "[::ffff:172.18.0.2]:1", "", true},
		"listed range":                 {proxies, tcp, "10.1.2.3:1", "", true},
		"listed IPv6 range":            {proxies, tcp, "[fd12::1%eth0]:1", "", true},
		"next to a listed address":     {proxies, tcp, "172.18.0.3:1", "", false},
		"outside of a listed range":    {proxies, tcp, "10.2.0.1:1", "", false},
		"local when others are listed": {proxies, tcp, "127.0.0.1:1", "", false},
		"only invalid proxies":         {[]string{"proxy"}, tcp, "127.0.0.1:1", "", false},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := &mockUserStore{users: map[string]*users.User{"admin": {Username: "admin"}}}
			req, _ := http.NewRequest(http.MethodPost, "/", http.NoBody)
			req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, tc.local))
			req.RemoteAddr = tc.remote
			req.Header.Set("X-Remote-User", "admin")
			for _, header := range []string{"X-Forwarded-For", "X-Real-Ip"} {
				req.Header.Set(header, tc.forwarded)
			}

			auth := ProxyAuth{Header: "X-Remote-User", TrustedProxies: tc.trusted}
			user, err := auth.Auth(req, store, &settings.Settings{}, &settings.Server{Root: t.TempDir()})
			if tc.allowed && (err != nil || user.Username != "admin") {
				t.Errorf("user = %v, error = %v; want admin", user, err)
			}
			if !tc.allowed && !errors.Is(err, os.ErrPermission) {
				t.Errorf("VULNERABLE: user = %v, error = %v; want %v", user, err, os.ErrPermission)
			}
		})
	}
}

func TestProxyAuthRequiresUsername(t *testing.T) {
	t.Parallel()

	req, _ := http.NewRequest(http.MethodPost, "/", http.NoBody)
	req.RemoteAddr = "127.0.0.1:1234"
	store := &mockUserStore{users: make(map[string]*users.User)}
	_, err := ProxyAuth{Header: "X-Remote-User"}.Auth(req, store, &settings.Settings{}, &settings.Server{Root: t.TempDir()})
	if !errors.Is(err, os.ErrPermission) || len(store.users) != 0 {
		t.Errorf("error = %v, users = %v; want %v and no users", err, store.users, os.ErrPermission)
	}
}
