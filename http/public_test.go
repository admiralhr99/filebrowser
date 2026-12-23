package fbhttp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/asdine/storm/v3"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
	"github.com/spf13/afero"
)

func TestPublicShareHandlerAuthentication(t *testing.T) {
	t.Parallel()

	const passwordBcrypt = "$2y$10$TFAmdCbyd/mEZDe5fUeZJu.MaJQXRTwdqb/IQV.eTn6dWrF58gCSe"
	testCases := map[string]struct {
		share              *share.Link
		req                *http.Request
		sharePerm          bool
		downloadPerm       bool
		expectedStatusCode int
	}{
		"Public share, no auth required": {
			share:              &share.Link{Hash: "h", UserID: 1},
			req:                newHTTPRequest(t),
			sharePerm:          true,
			downloadPerm:       true,
			expectedStatusCode: 200,
		},
		"Private share, no auth provided, 401": {
			share:              &share.Link{Hash: "h", UserID: 1, PasswordHash: passwordBcrypt},
			req:                newHTTPRequest(t),
			sharePerm:          true,
			downloadPerm:       true,
			expectedStatusCode: 401,
		},
		"Private share, authentication via token": {
			share: &share.Link{Hash: "h", UserID: 1, PasswordHash: passwordBcrypt},
			req: newHTTPRequest(t, func(r *http.Request) {
				token, err := newShareToken(
					&data{settings: &settings.Settings{Key: []byte("key")}, server: &settings.Server{}},
					&share.Link{Hash: "h", PasswordHash: passwordBcrypt},
				)
				if err != nil {
					t.Fatalf("failed to create token: %v", err)
				}
				r.URL.RawQuery = "token=" + token
			}),
			sharePerm:          true,
			downloadPerm:       true,
			expectedStatusCode: 200,
		},
		"Private share, authentication via invalid token, 401": {
			share:              &share.Link{Hash: "h", UserID: 1, PasswordHash: passwordBcrypt},
			req:                newHTTPRequest(t, func(r *http.Request) { r.URL.RawQuery = "token=1234" }),
			sharePerm:          true,
			downloadPerm:       true,
			expectedStatusCode: 401,
		},
		"Private share, authentication via password": {
			share:              &share.Link{Hash: "h", UserID: 1, PasswordHash: passwordBcrypt},
			req:                newHTTPRequest(t, func(r *http.Request) { r.Header.Set("X-SHARE-PASSWORD", "password") }),
			sharePerm:          true,
			downloadPerm:       true,
			expectedStatusCode: 200,
		},
		"Private share, authentication via invalid password, 401": {
			share:              &share.Link{Hash: "h", UserID: 1, PasswordHash: passwordBcrypt},
			req:                newHTTPRequest(t, func(r *http.Request) { r.Header.Set("X-SHARE-PASSWORD", "wrong-password") }),
			sharePerm:          true,
			downloadPerm:       true,
			expectedStatusCode: 401,
		},
		"Share owner lost share permission, 403": {
			share:              &share.Link{Hash: "h", UserID: 1},
			req:                newHTTPRequest(t),
			sharePerm:          false,
			downloadPerm:       true,
			expectedStatusCode: 403,
		},
		"Share owner lost download permission, 403": {
			share:              &share.Link{Hash: "h", UserID: 1},
			req:                newHTTPRequest(t),
			sharePerm:          true,
			downloadPerm:       false,
			expectedStatusCode: 403,
		},
	}

	for name, tc := range testCases {
		for handlerName, handler := range map[string]handleFunc{"public share handler": publicShareHandler, "public dl handler": publicDlHandler} {
			name, tc, handlerName, handler := name, tc, handlerName, handler
			t.Run(fmt.Sprintf("%s: %s", handlerName, name), func(t *testing.T) {
				t.Parallel()

				dbPath := filepath.Join(t.TempDir(), "db")
				db, err := storm.Open(dbPath)
				if err != nil {
					t.Fatalf("failed to open db: %v", err)
				}

				t.Cleanup(func() {
					if err := db.Close(); err != nil {
						t.Errorf("failed to close db: %v", err)
					}
				})

				storage, err := bolt.NewStorage(db)
				if err != nil {
					t.Fatalf("failed to get storage: %v", err)
				}
				if err := storage.Share.Save(tc.share); err != nil {
					t.Fatalf("failed to save share: %v", err)
				}
				if err := storage.Users.Save(&users.User{
					Username: "username",
					Password: "pw",
					Perm: users.Permissions{
						Share:    tc.sharePerm,
						Download: tc.downloadPerm,
					},
				}); err != nil {
					t.Fatalf("failed to save user: %v", err)
				}
				if err := storage.Settings.Save(&settings.Settings{Key: []byte("key")}); err != nil {
					t.Fatalf("failed to save settings: %v", err)
				}

				storage.Users = &customFSUser{
					Store: storage.Users,
					fs:    &afero.MemMapFs{},
				}

				recorder := httptest.NewRecorder()
				handler := handle(handler, "", storage, &settings.Server{})

				handler.ServeHTTP(recorder, tc.req)
				result := recorder.Result()
				defer result.Body.Close()
				if result.StatusCode != tc.expectedStatusCode {
					t.Errorf("expected status code %d, got status code %d", tc.expectedStatusCode, result.StatusCode)
				}
			})
		}
	}
}

// Regression for GHSA-3v48-283x-f2w4: the token that downloads pass in their URL
// was generated once per share and never changed, so that a single leaked link
// gave access without the password for as long as the share existed.
func TestShareTokenIsLimited(t *testing.T) {
	const password = "password"
	hash, err := users.HashPwd(password)
	if err != nil {
		t.Fatal(err)
	}
	otherHash, err := users.HashPwd(password)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	key := []byte("test-signing-key")
	perm := users.Permissions{Share: true, Download: true}
	st := rootedUserStorage(t, perm, key, "/")
	for _, link := range []*share.Link{
		{Hash: "a", PasswordHash: hash},
		{Hash: "same-password", PasswordHash: hash},
		{Hash: "public"},
	} {
		link.Path, link.UserID = "/file.txt", 1
		if err := st.Share.Save(link); err != nil {
			t.Fatal(err)
		}
	}

	get := func(handler handleFunc, share, token, password string, srv *settings.Server) *httptest.ResponseRecorder {
		srv.Root = root
		req, _ := http.NewRequest(http.MethodGet, share+"?token="+url.QueryEscape(token), http.NoBody)
		req.Header.Set("X-SHARE-PASSWORD", password)
		rec := httptest.NewRecorder()
		handle(handler, "", st, srv).ServeHTTP(rec, req)
		return rec
	}
	issue := func(share, token, password string, srv *settings.Server) string {
		t.Helper()
		rec := get(publicShareHandler, share, token, password, srv)
		var file struct{ Token string }
		if err := json.Unmarshal(rec.Body.Bytes(), &file); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %q", rec.Code, rec.Body.String())
		}
		return file.Token
	}

	token := issue("a", "", password, &settings.Server{})
	expired := issue("a", "", password, &settings.Server{TokenExpirationTime: "-1s"})
	if token == "" || expired == "" {
		t.Fatal("no token was issued for the password")
	}
	if got := issue("public", "", "", &settings.Server{}); got != "" {
		t.Errorf("token of a share without a password = %q, want none", got)
	}
	// Whoever has a token must not get to extend it.
	if got := issue("a", token, "", &settings.Server{}); got != token {
		t.Errorf("a new token was issued without the password")
	}

	check := func(name, share, token string, want int) {
		t.Helper()
		if rec := get(publicDlHandler, share, token, "", &settings.Server{}); rec.Code != want {
			t.Errorf("%s: status = %d, want %d", name, rec.Code, want)
		}
	}
	check("valid token", "a", token, http.StatusOK)
	check("no token", "a", "", http.StatusUnauthorized)
	check("expired token", "a", expired, http.StatusUnauthorized)
	check("token of another share", "same-password", token, http.StatusUnauthorized)
	check("token of a session", "a", signToken(t, perm, key), http.StatusUnauthorized)

	if err := st.Share.Save(&share.Link{Hash: "a", PasswordHash: otherHash, Path: "/file.txt", UserID: 1}); err != nil {
		t.Fatal(err)
	}
	check("token for the previous password", "a", token, http.StatusUnauthorized)
}

// TestPublicShareHandlerRules ensures that owner rules keep applying to paths
// below a shared directory, even though the share rebases the filesystem onto
// that directory. A deny rule relative to the owner's scope must not be
// bypassable by requesting the blocked path through the public share.
func TestPublicShareHandlerRules(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		handler            handleFunc
		path               string
		expectedStatusCode int
	}{
		"blocked file via dl handler, 403": {
			handler:            publicDlHandler,
			path:               "h/private/secret.txt",
			expectedStatusCode: 403,
		},
		"blocked dir listing via share handler, 403": {
			handler:            publicShareHandler,
			path:               "h/private/",
			expectedStatusCode: 403,
		},
		"blocked dir download via dl handler, 403": {
			handler:            publicDlHandler,
			path:               "h/private/",
			expectedStatusCode: 403,
		},
		"allowed file via dl handler, 200": {
			handler:            publicDlHandler,
			path:               "h/public/readme.txt",
			expectedStatusCode: 200,
		},
		"allowed dir listing via share handler, 200": {
			handler:            publicShareHandler,
			path:               "h/public/",
			expectedStatusCode: 200,
		},
	}

	for name, tc := range testCases {
		name, tc := name, tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dbPath := filepath.Join(t.TempDir(), "db")
			db, err := storm.Open(dbPath)
			if err != nil {
				t.Fatalf("failed to open db: %v", err)
			}
			t.Cleanup(func() {
				if err := db.Close(); err != nil {
					t.Errorf("failed to close db: %v", err)
				}
			})

			storage, err := bolt.NewStorage(db)
			if err != nil {
				t.Fatalf("failed to get storage: %v", err)
			}
			if err := storage.Share.Save(&share.Link{Hash: "h", UserID: 1, Path: "/projects"}); err != nil {
				t.Fatalf("failed to save share: %v", err)
			}
			if err := storage.Users.Save(&users.User{
				Username: "username",
				Password: "pw",
				Perm:     users.Permissions{Share: true, Download: true},
				Rules: []rules.Rule{
					{Allow: false, Path: "/projects/private"},
				},
			}); err != nil {
				t.Fatalf("failed to save user: %v", err)
			}
			if err := storage.Settings.Save(&settings.Settings{Key: []byte("key")}); err != nil {
				t.Fatalf("failed to save settings: %v", err)
			}

			fs := files.NewScopedFs(afero.NewOsFs(), t.TempDir())
			if err := fs.MkdirAll("/projects/private", 0o755); err != nil {
				t.Fatalf("failed to create private dir: %v", err)
			}
			if err := fs.MkdirAll("/projects/public", 0o755); err != nil {
				t.Fatalf("failed to create public dir: %v", err)
			}
			if err := afero.WriteFile(fs, "/projects/private/secret.txt", []byte("top secret"), 0o600); err != nil {
				t.Fatalf("failed to write secret file: %v", err)
			}
			if err := afero.WriteFile(fs, "/projects/public/readme.txt", []byte("hello"), 0o600); err != nil {
				t.Fatalf("failed to write public file: %v", err)
			}

			storage.Users = &customFSUser{
				Store: storage.Users,
				fs:    fs,
			}

			req := newHTTPRequest(t, func(r *http.Request) { r.URL.Path = tc.path })

			recorder := httptest.NewRecorder()
			handler := handle(tc.handler, "", storage, &settings.Server{})

			handler.ServeHTTP(recorder, req)
			result := recorder.Result()
			defer result.Body.Close()
			if result.StatusCode != tc.expectedStatusCode {
				t.Errorf("expected status code %d, got status code %d", tc.expectedStatusCode, result.StatusCode)
			}
		})
	}
}

func newHTTPRequest(t *testing.T, requestModifiers ...func(*http.Request)) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, "h", http.NoBody)
	if err != nil {
		t.Fatalf("failed to construct request: %v", err)
	}
	for _, modify := range requestModifiers {
		modify(r)
	}
	return r
}

type customFSUser struct {
	users.Store
	fs afero.Fs
	// followExternal mirrors Server.FollowExternalSymlinks: when set, the
	// provided fs is used as-is (a bare BasePathFs that follows symlinks);
	// otherwise it is wrapped in a symlink-confining ScopedFs.
	followExternal bool
}

func (cu *customFSUser) Get(baseScope string, followExternalSymlinks bool, id interface{}) (*users.User, error) {
	user, err := cu.Store.Get(baseScope, followExternalSymlinks, id)
	if err != nil {
		return nil, err
	}
	// Inject a filesystem rooted at the test's temp scope, standing in for the
	// one users.User.Clean would build in production.
	if cu.followExternal {
		user.Fs = cu.fs
	} else {
		user.Fs = files.NewScopedFs(cu.fs, "/")
	}

	return user, nil
}
