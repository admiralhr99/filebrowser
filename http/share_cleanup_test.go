package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

// rootedUserStorage returns a storage holding one user per scope, with IDs that
// count up from 1. Unlike with scopedUserStorage the scopes are resolved below
// Server.Root, through the same filesystem as in production.
func rootedUserStorage(t *testing.T, perm users.Permissions, key []byte, scopes ...string) *storage.Storage {
	t.Helper()

	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatalf("failed to get storage: %v", err)
	}
	if err := st.Settings.Save(&settings.Settings{Key: key}); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}
	for _, scope := range scopes {
		if err := st.Users.Save(&users.User{Username: "u:" + scope, Password: "pw", Scope: scope, Perm: perm}); err != nil {
			t.Fatalf("failed to save user: %v", err)
		}
	}
	return st
}

// Regression for GHSA-r6pg-pg54-rcr5 and GHSA-m8v4-4w34-rrvf: a share outlived
// its file when another user whose scope overlaps deleted it, or when it was
// renamed, and then exposed whatever was later created at the same path.
func TestSharesFollowTheirFile(t *testing.T) {
	key := []byte("test-signing-key")
	perm := users.Permissions{Rename: true, Delete: true, Create: true, Modify: true, Share: true, Download: true}

	shares := []*share.Link{
		{Hash: "admin-dir", UserID: 1, Path: "/alice/dir"},
		{Hash: "admin-file", UserID: 1, Path: "/alice/dir/file.txt"},
		{Hash: "admin-missing", UserID: 1, Path: "/alice/dir/missing"},
		{Hash: "admin-sibling", UserID: 1, Path: "/alice/dir2"},
		{Hash: "admin-parent", UserID: 1, Path: "/alice"},
		{Hash: "admin-link", UserID: 1, Path: "/link/file.txt"},
		{Hash: "admin-other", UserID: 1, Path: "/dir"},
		{Hash: "alice-dir", UserID: 2, Path: "/dir"},
		{Hash: "alice-file", UserID: 2, Path: "/dir/file.txt"},
		{Hash: "alice-sibling", UserID: 2, Path: "/dir2"},
		{Hash: "bob-dir", UserID: 3, Path: "/dir"},
		{Hash: "gone-dir", UserID: 9, Path: "/dir"},
	}
	inDir := []string{"admin-dir", "admin-file", "admin-link", "admin-missing", "alice-dir", "alice-file"}

	del := resourceDeleteHandler(diskcache.NewNoOp())
	patch := resourcePatchHandler(diskcache.NewNoOp())
	testCases := map[string]struct {
		userID  uint
		handler handleFunc
		method  string
		url     string
		status  int
		removed []string
	}{
		"delete by the narrower scope": {2, del, http.MethodDelete, "/dir", http.StatusNoContent, inDir},
		"delete by the wider scope":    {1, del, http.MethodDelete, "/alice/dir", http.StatusNoContent, inDir},
		"delete with a trailing slash": {2, del, http.MethodDelete, "/dir/", http.StatusNoContent, inDir},
		"delete of a single file": {2, del, http.MethodDelete, "/dir/file.txt", http.StatusNoContent,
			[]string{"admin-file", "admin-link", "alice-file"}},
		"delete of the link only":      {1, del, http.MethodDelete, "/link", http.StatusNoContent, []string{"admin-link"}},
		"delete in an unrelated scope": {3, del, http.MethodDelete, "/dir", http.StatusNoContent, []string{"bob-dir"}},
		"rename":                       {2, patch, http.MethodPatch, "/dir?action=rename&destination=/moved", http.StatusOK, inDir},
		"rename of a parent": {1, patch, http.MethodPatch, "/alice?action=rename&destination=/moved", http.StatusOK,
			append([]string{"admin-parent", "admin-sibling", "alice-sibling"}, inDir...)},
		"copy":             {2, patch, http.MethodPatch, "/dir?action=copy&destination=/copied", http.StatusOK, nil},
		"conflicting move": {2, patch, http.MethodPatch, "/dir?action=rename&destination=/dir2", http.StatusConflict, nil},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"alice/dir", "alice/dir2", "bob/dir", "dir"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "alice/dir/file.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("alice/dir", filepath.Join(root, "link")); err != nil {
				t.Skipf("cannot create symlink: %v", err)
			}

			st := rootedUserStorage(t, perm, key, "/", "/alice", "/bob")
			for _, link := range shares {
				if err := st.Share.Save(link); err != nil {
					t.Fatal(err)
				}
			}

			req, _ := http.NewRequest(tc.method, tc.url, http.NoBody)
			req.Header.Set("X-Auth", signShareTestToken(t, tc.userID, "", perm, key))
			rec := httptest.NewRecorder()
			handle(tc.handler, "", st, &settings.Server{Root: root}).ServeHTTP(rec, req)
			// A handler returning 0 leaves the recorder at its default of 200.
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.status, rec.Body.String())
			}

			for _, link := range shares {
				_, err := st.Share.GetByHash(link.Hash)
				if kept, want := err == nil, !slices.Contains(tc.removed, link.Hash); kept != want {
					t.Errorf("share %s of %s kept = %t, want %t", link.Hash, link.Path, kept, want)
				}
			}
		})
	}
}
