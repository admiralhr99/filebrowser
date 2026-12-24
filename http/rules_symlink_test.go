package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/users"
)

// Regression for GHSA-7w29-q235-57m9: rules were matched against the requested
// path only, while the filesystem follows symbolic links that stay within the
// scope, so a link leading to a denied path was an alias that evaded its rule.
func TestRulesApplyToSymlinkTargets(t *testing.T) {
	scope := t.TempDir()
	for _, dir := range []string{"denied/sub", "allowed", "public"} {
		if err := os.MkdirAll(filepath.Join(scope, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{
		"denied/secret.txt":     "SECRET",
		"denied/sub/secret.txt": "SECRET",
		"public/readme.txt":     "hello",
	} {
		if err := os.WriteFile(filepath.Join(scope, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"allowed/dir":      "../denied",
		"allowed/file.txt": "../denied/secret.txt",
		"allowed/chain":    "dir/sub",
		"allowed/dangling": "../denied/new.txt",
		"allowed/ok":       "../public",
	} {
		if err := os.Symlink(target, filepath.Join(scope, link)); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Create: true, Modify: true, Download: true, Share: true}
	st := scopedUserStorage(t, scope, perm, key)
	if err := st.Settings.Save(&settings.Settings{Key: key, Rules: []rules.Rule{{Path: "/denied"}}}); err != nil {
		t.Fatal(err)
	}
	for hash, path := range map[string]string{"parent": "/allowed", "alias": "/allowed/dir", "ok": "/allowed/ok"} {
		if err := st.Share.Save(&share.Link{Hash: hash, Path: path, UserID: 1}); err != nil {
			t.Fatal(err)
		}
	}

	post := resourcePostHandler(diskcache.NewNoOp())
	patch := resourcePatchHandler(diskcache.NewNoOp())
	testCases := map[string]struct {
		handler handleFunc
		method  string
		url     string
		want    int
	}{
		"read through a directory link":     {rawHandler, http.MethodGet, "/allowed/dir/secret.txt", http.StatusForbidden},
		"read through a file link":          {rawHandler, http.MethodGet, "/allowed/file.txt", http.StatusForbidden},
		"read through a chain of links":     {rawHandler, http.MethodGet, "/allowed/chain/secret.txt", http.StatusForbidden},
		"list through a link":               {resourceGetHandler, http.MethodGet, "/allowed/dir/", http.StatusForbidden},
		"overwrite through a link":          {resourcePutHandler, http.MethodPut, "/allowed/file.txt", http.StatusForbidden},
		"create through a directory link":   {post, http.MethodPost, "/allowed/dir/new.txt", http.StatusForbidden},
		"create through a dangling link":    {post, http.MethodPost, "/allowed/dangling?override=true", http.StatusForbidden},
		"copy through a link":               {patch, http.MethodPatch, "/allowed/file.txt?action=copy&destination=/public/x", http.StatusForbidden},
		"copy a tree that contains a link":  {patch, http.MethodPatch, "/allowed?action=copy&destination=/public/x", http.StatusForbidden},
		"share below a shared parent":       {publicDlHandler, http.MethodGet, "parent/dir/secret.txt", http.StatusForbidden},
		"share of the link":                 {publicDlHandler, http.MethodGet, "alias/secret.txt", http.StatusForbidden},
		"link to an allowed path":           {rawHandler, http.MethodGet, "/allowed/ok/readme.txt", http.StatusOK},
		"share of a link to an allowed dir": {publicDlHandler, http.MethodGet, "ok/readme.txt", http.StatusOK},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, tc.url, strings.NewReader("overwritten"))
			req.Header.Set("X-Auth", signToken(t, perm, key))
			rec := httptest.NewRecorder()
			handle(tc.handler, "", st, &settings.Server{}).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d; body=%q", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "SECRET") {
				t.Errorf("VULNERABLE: denied content served: %q", rec.Body.String())
			}
		})
	}

	if data, _ := os.ReadFile(filepath.Join(scope, "denied", "secret.txt")); string(data) != "SECRET" {
		t.Errorf("VULNERABLE: denied file overwritten through a link: %q", data)
	}
	if _, err := os.Stat(filepath.Join(scope, "denied", "new.txt")); err == nil {
		t.Error("VULNERABLE: file created in a denied directory through a link")
	}
}

// Rules below a share have to hold as well when the path to the shared
// directory itself leads through a link: the rule names the real location.
func TestRulesApplyBelowShareReachedThroughSymlink(t *testing.T) {
	scope := t.TempDir()
	if err := os.MkdirAll(filepath.Join(scope, "data", "private"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, "data", "private", "secret.txt"), []byte("SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data", filepath.Join(scope, "alias")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	key := []byte("test-signing-key")
	st := scopedUserStorage(t, scope, users.Permissions{Download: true, Share: true}, key)
	if err := st.Settings.Save(&settings.Settings{Key: key, Rules: []rules.Rule{{Path: "/data/private"}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Share.Save(&share.Link{Hash: "h", Path: "/alias", UserID: 1}); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodGet, "h/private/secret.txt", http.NoBody)
	rec := httptest.NewRecorder()
	handle(publicDlHandler, "", st, &settings.Server{}).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("VULNERABLE: status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
}
