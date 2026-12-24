package fbhttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/golang-jwt/jwt/v5"

	fbAuth "github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

// sessionFixture serves the whole API for the users alice, an administrator, and
// bob, who both have testUserPassword.
type sessionFixture struct {
	t       *testing.T
	handler http.Handler
	store   *storage.Storage
	key     []byte
}

func newSessionFixture(t *testing.T) *sessionFixture {
	t.Helper()

	key := []byte("test-signing-key")
	st := rootedUserStorage(t, users.Permissions{}, key)
	if err := st.Settings.Save(&settings.Settings{Key: key, AuthMethod: fbAuth.MethodJSONAuth, MinimumPasswordLength: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.Auth.Save(&fbAuth.JSONAuth{}); err != nil {
		t.Fatal(err)
	}
	hash, err := users.HashPwd(testUserPassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		user := &users.User{Username: name, Password: hash, Scope: "/", Perm: users.Permissions{Admin: name == "alice", Share: true, Download: true}}
		if err := st.Users.Save(user); err != nil {
			t.Fatal(err)
		}
	}

	cache := newMemoryUploadCache()
	t.Cleanup(cache.Close)
	handler, err := NewHandler(nil, diskcache.NewNoOp(), cache, st, &settings.Server{Root: t.TempDir()}, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	return &sessionFixture{t: t, handler: handler, store: st, key: key}
}

func (f *sessionFixture) do(method, path, token, body string) *httptest.ResponseRecorder {
	req, _ := http.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Auth", token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

// token sends a request that is answered with a token.
func (f *sessionFixture) token(path, token, body string) string {
	f.t.Helper()
	rec := f.do(http.MethodPost, path, token, body)
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), ".") != 2 {
		f.t.Fatalf("POST %s = %d, body=%q; want a token", path, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func (f *sessionFixture) login(username string) string {
	f.t.Helper()
	return f.token("/api/login", "", fmt.Sprintf(`{"username":%q,"password":%q}`, username, testUserPassword))
}

func (f *sessionFixture) check(name, token string, valid bool) {
	f.t.Helper()
	want := http.StatusUnauthorized
	if valid {
		want = http.StatusOK
	}
	if rec := f.do(http.MethodGet, "/api/resources/", token, ""); rec.Code != want {
		f.t.Errorf("%s: status = %d, want %d", name, rec.Code, want)
	}
	if rec := f.do(http.MethodPost, "/api/renew", token, ""); rec.Code != want {
		f.t.Errorf("%s: status of renewal = %d, want %d", name, rec.Code, want)
	}
}

// Regression for GHSA-7xwp-2cpp-p8r7: logging out only made the client forget
// its token, which stayed valid and could be renewed forever.
func TestLogoutEndsSession(t *testing.T) {
	f := newSessionFixture(t)

	token := f.login("bob")
	renewed := f.token("/api/renew", token, "")
	otherDevice := f.login("bob")
	f.check("token before the logout", token, true)

	if rec := f.do(http.MethodPost, "/api/logout", renewed, ""); rec.Code != http.StatusOK {
		t.Fatalf("logout = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	f.check("VULNERABLE: token that was logged out", renewed, false)
	f.check("VULNERABLE: token it was renewed from", token, false)
	f.check("token of another device", otherDevice, true)
	f.check("token of a new login", f.login("bob"), true)

	// GET requests are identified by a cookie as well.
	req, _ := http.NewRequest(http.MethodGet, "/api/resources/", http.NoBody)
	req.AddCookie(&http.Cookie{Name: "auth", Value: token})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("VULNERABLE: cookie that was logged out = %d, want 401", rec.Code)
	}

	if rec := f.do(http.MethodPost, "/api/logout", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("logout without a token = %d, want 401", rec.Code)
	}
}

// Also of GHSA-7xwp-2cpp-p8r7: a token that was replaced by a new one stayed
// valid, and could be exchanged for further ones over and over again.
func TestRenewalEndsToken(t *testing.T) {
	f := newSessionFixture(t)
	other := f.login("bob")

	token := f.login("bob")
	f.check("token during the grace period", f.token("/api/renew", token, ""), true)
	f.check("token it was renewed from, during the grace period", token, true)

	defer func(period time.Duration) { renewGracePeriod = period }(renewGracePeriod)
	renewGracePeriod = 0

	renewed := f.token("/api/renew", token, "")
	f.check("VULNERABLE: token that was replaced", token, false)
	if rec := f.do(http.MethodGet, "/api/resources/", renewed, ""); rec.Code != http.StatusOK {
		t.Errorf("new token: status = %d, want 200", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/api/resources/", other, ""); rec.Code != http.StatusOK {
		t.Errorf("token of another login: status = %d, want 200", rec.Code)
	}
}

// Regression for GHSA-v7vv-5wj2-gfcj: changing a password, also as the reaction
// to it having leaked, left everyone who had logged in with the old one in.
func TestPasswordChangeEndsSessions(t *testing.T) {
	const change = `{"what":"user","which":[%q],"current_password":"` + testUserPassword + `",` +
		`"data":{"id":%d,"password":"another-password","locale":"es"}}`

	t.Run("own password", func(t *testing.T) {
		f := newSessionFixture(t)
		token, other, alice := f.login("bob"), f.login("bob"), f.login("alice")

		rec := f.do(http.MethodPut, "/api/users/2", token, fmt.Sprintf(change, "password", 2))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body=%q", rec.Code, rec.Body.String())
		}
		f.check("VULNERABLE: token of another session", other, false)
		f.check("VULNERABLE: previous token of the same session", token, false)
		f.check("token of another user", alice, true)

		renewed := rec.Header().Get("X-New-Token")
		f.check("token sent in response", renewed, true)
		if got := rec.Header().Get("X-Renew-Token"); got != "" {
			t.Errorf("X-Renew-Token = %q, but the token cannot be renewed", got)
		}

		if rec := f.do(http.MethodPost, "/api/logout", renewed, ""); rec.Code != http.StatusOK {
			t.Errorf("logout = %d, want 200", rec.Code)
		}
		f.check("VULNERABLE: token sent in response after the logout", renewed, false)
	})

	t.Run("password set by an administrator", func(t *testing.T) {
		f := newSessionFixture(t)
		bob, alice := f.login("bob"), f.login("alice")

		rec := f.do(http.MethodPut, "/api/users/2", alice, fmt.Sprintf(change, "password", 2))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body=%q", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-New-Token"); got != "" {
			t.Error("VULNERABLE: a token was sent for changing someone else's password")
		}
		f.check("VULNERABLE: token of the user", bob, false)
		f.check("token of the administrator", alice, true)
	})

	t.Run("other setting", func(t *testing.T) {
		f := newSessionFixture(t)
		token := f.login("bob")
		rec := f.do(http.MethodPut, "/api/users/2", token, fmt.Sprintf(change, "locale", 2))
		if rec.Code != http.StatusOK || rec.Header().Get("X-New-Token") != "" {
			t.Errorf("status = %d, new token = %q; want 200 and none", rec.Code, rec.Header().Get("X-New-Token"))
		}
		f.check("token", token, true)
	})

	t.Run("deleted user", func(t *testing.T) {
		f := newSessionFixture(t)
		bob, alice := f.login("bob"), f.login("alice")
		rec := f.do(http.MethodDelete, "/api/users/2", alice, `{"current_password":"`+testUserPassword+`"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body=%q", rec.Code, rec.Body.String())
		}
		f.check("token of the user", bob, false)
	})
}

// Tokens of previous versions cannot be revoked, so they must not be accepted.
func TestTokensWithoutSessionAreRejected(t *testing.T) {
	f := newSessionFixture(t)
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user": map[string]any{"id": 2},
		"iat":  time.Now().Unix(),
		"exp":  time.Now().Add(time.Hour).Unix(),
	}).SignedString(f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.check("VULNERABLE: token without a session", token, false)
}
