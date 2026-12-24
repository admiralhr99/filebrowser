package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	fbAuth "github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

const testUserPassword = "the-current-password"

// userRequest sends a request to handler, mounted at /users/{id}, on behalf of
// the user with ID 1.
func userRequest(t *testing.T, st *storage.Storage, handler handleFunc, method, body string) *httptest.ResponseRecorder {
	t.Helper()

	router := mux.NewRouter()
	router.Handle("/users/{id:[0-9]+}", handle(handler, "", st, &settings.Server{}))

	req, _ := http.NewRequest(method, "/users/1", strings.NewReader(body))
	req.Header.Set("X-Auth", userToken(t, st))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// userToken returns a token for the user with ID 1 as they are stored.
func userToken(t *testing.T, st *storage.Storage) string {
	t.Helper()

	set, err := st.Settings.Get()
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.Users.Get("", false, uint(1))
	if err != nil {
		t.Fatal(err)
	}
	token, err := createToken(&data{settings: set}, user, "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// jsonAuthStorage returns a storage that uses JSON auth, holding a user with
// testUserPassword.
func jsonAuthStorage(t *testing.T, perm users.Permissions) *storage.Storage {
	t.Helper()

	key := []byte("test-signing-key")
	st := rootedUserStorage(t, perm, key, "/")
	if err := st.Settings.Save(&settings.Settings{Key: key, AuthMethod: fbAuth.MethodJSONAuth, MinimumPasswordLength: 1}); err != nil {
		t.Fatal(err)
	}
	hash, err := users.HashPwd(testUserPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Users.Update(&users.User{ID: 1, Password: hash}, "Password"); err != nil {
		t.Fatal(err)
	}
	return st
}

// Changing anything that matters takes the current password, so that a session
// that was left open or stolen cannot be turned into permanent access. It used
// to be enough to omit the fields, which updates all of them.
func TestUserPutRequiresCurrentPassword(t *testing.T) {
	const data = `"data":{"id":1,"username":"new","password":"another-password","scope":"/new","locale":"es",` +
		`"lockPassword":true,"commands":["id"],"perm":{"admin":true,"execute":true},"rules":[{"path":"/x"}]}`

	testCases := map[string]bool{ // whether the current password is required
		`"which":[]`:                          true,
		`"which":null`:                        true,
		`"what":"user"`:                       true, // no which
		`"which":["all"]`:                     true,
		`"which":["password"]`:                true,
		`"which":["Password"]`:                true,
		`"which":["username"]`:                true,
		`"which":["scope"]`:                   true,
		`"which":["\u017fcope"]`:              true, // a letter that is title-cased to "S"
		`"which":["lockPassword"]`:            true,
		`"which":["commands"]`:                true,
		`"which":["perm"]`:                    true,
		`"which":["rules"]`:                   true,
		`"which":["locale","perm"]`:           true,
		`"which":["locale"]`:                  false,
		`"which":["locale","aceEditorTheme"]`: false,
	}
	for which, required := range testCases {
		t.Run(which, func(t *testing.T) {
			st := jsonAuthStorage(t, users.Permissions{Admin: true})
			before, err := st.Users.Get("", false, uint(1))
			if err != nil {
				t.Fatal(err)
			}

			rec := userRequest(t, st, userPutHandler, http.MethodPut, `{"what":"user",`+which+`,`+data+`}`)
			after, err := st.Users.Get("", false, uint(1))
			if err != nil {
				t.Fatal(err)
			}
			if !required {
				if rec.Code != http.StatusOK || after.Locale != "es" {
					t.Errorf("status = %d, locale = %q; want the change to be accepted", rec.Code, after.Locale)
				}
				return
			}
			if rec.Code != http.StatusBadRequest {
				t.Errorf("VULNERABLE: status without the current password = %d, want 400", rec.Code)
			}
			if after.Password != before.Password || after.Username != before.Username || after.Scope != before.Scope {
				t.Error("VULNERABLE: the user was changed without the current password")
			}

			rec = userRequest(t, st, userPutHandler, http.MethodPut,
				`{"what":"user","current_password":"`+testUserPassword+`",`+which+`,`+data+`}`)
			if rec.Code != http.StatusOK {
				t.Errorf("status with the current password = %d, want 200; body=%q", rec.Code, rec.Body.String())
			}
		})
	}
}

// A request without the data of the user used to panic, and its body was read
// into memory without a limit.
func TestUserHandlersRejectInvalidBodies(t *testing.T) {
	st := jsonAuthStorage(t, users.Permissions{Admin: true, Share: true, Download: true})
	padding := strings.Repeat(" ", maxJSONBodySize)
	credentials := `"current_password":"` + testUserPassword + `"`

	testCases := map[string]struct {
		handler handleFunc
		method  string
		body    string
	}{
		"create without data": {userPostHandler, http.MethodPost, `{"what":"user",` + credentials + `}`},
		"update without data": {userPutHandler, http.MethodPut, `{"what":"user",` + credentials + `,"data":null}`},
		"oversized create": {userPostHandler, http.MethodPost,
			`{"what":"user",` + credentials + padding + `,"data":{"username":"x","password":"a-new-password"}}`},
		"oversized update": {userPutHandler, http.MethodPut,
			`{"what":"user","which":["locale"]` + padding + `,"data":{"id":1}}`},
		"oversized delete": {userDeleteHandler, http.MethodDelete, `{` + padding + credentials + `}`},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			rec := userRequest(t, st, tc.handler, tc.method, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400; body=%q", rec.Code, rec.Body.String())
			}
		})
	}
	t.Run("oversized share", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(`{`+padding+`}`))
		req.Header.Set("X-Auth", userToken(t, st))
		rec := httptest.NewRecorder()
		handle(sharePostHandler, "", st, &settings.Server{Root: t.TempDir()}).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400; body=%q", rec.Code, rec.Body.String())
		}
	})
}
