//go:build unix

package fbhttp

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/users"
)

// Regression for GHSA-8q5j-8wcr-8v2v: opening a named pipe blocks until
// something opens its other end, so a request that reached one never returned.
func TestNamedPipesDoNotBlockRequests(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pipe", "pipe.srt", "pipe.png"} {
		if err := syscall.Mkfifo(filepath.Join(root, name), 0o644); err != nil {
			t.Skipf("cannot create named pipe: %v", err)
		}
	}
	if err := os.Symlink("pipe", filepath.Join(root, "link")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Create: true, Rename: true, Modify: true, Share: true, Download: true}
	st := rootedUserStorage(t, perm, key, "/")
	for hash, path := range map[string]string{"dir": "/", "pipe": "/pipe", "link": "/link"} {
		if err := st.Share.Save(&share.Link{Hash: hash, Path: path, UserID: 1}); err != nil {
			t.Fatal(err)
		}
	}

	post := resourcePostHandler(diskcache.NewNoOp())
	patch := resourcePatchHandler(diskcache.NewNoOp())
	cache := newMemoryUploadCache()
	t.Cleanup(cache.Close)

	testCases := map[string]struct {
		handler handleFunc
		method  string
		url     string
		want    int
	}{
		"archive of the directory":        {rawHandler, http.MethodGet, "/", http.StatusOK},
		"public archive of the directory": {publicDlHandler, http.MethodGet, "dir", http.StatusOK},
		"public download of a pipe":       {publicDlHandler, http.MethodGet, "pipe", http.StatusForbidden},
		"public download of a link":       {publicDlHandler, http.MethodGet, "link", http.StatusForbidden},
		"public download below a share":   {publicDlHandler, http.MethodGet, "dir/pipe", http.StatusForbidden},
		"download of a pipe":              {rawHandler, http.MethodGet, "/pipe", http.StatusOK},
		"download of a link":              {rawHandler, http.MethodGet, "/link", http.StatusForbidden},
		"details of a link":               {resourceGetHandler, http.MethodGet, "/link", http.StatusForbidden},
		"checksum of a pipe":              {resourceGetHandler, http.MethodGet, "/pipe?checksum=md5", http.StatusInternalServerError},
		"listing":                         {resourceGetHandler, http.MethodGet, "/", http.StatusOK},
		"subtitle":                        {subtitleHandler, http.MethodGet, "/pipe.srt", http.StatusForbidden},
		"overwrite":                       {resourcePutHandler, http.MethodPut, "/pipe", http.StatusForbidden},
		"upload over a pipe":              {post, http.MethodPost, "/link?override=true", http.StatusForbidden},
		"resumable upload over a pipe":    {tusPostHandler(cache), http.MethodPost, "/pipe?override=true", http.StatusForbidden},
		"copy":                            {patch, http.MethodPatch, "/pipe?action=copy&destination=/copy", http.StatusForbidden},
		"copy over a pipe":                {patch, http.MethodPatch, "/file.txt?action=copy&destination=/pipe&override=true", http.StatusForbidden},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			// More than a pipe's buffer holds, so that writing one blocks as well.
			req, _ := http.NewRequest(tc.method, tc.url, strings.NewReader(strings.Repeat("x", 1<<20)))
			req.Header.Set("X-Auth", signToken(t, perm, key))
			req.Header.Set("Upload-Length", "10")
			rec := httptest.NewRecorder()

			done := make(chan struct{})
			go func() {
				defer close(done)
				handle(tc.handler, "", st, &settings.Server{Root: root, TypeDetectionByHeader: true}).ServeHTTP(rec, req)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("VULNERABLE: the request is blocked by a named pipe")
			}

			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d; body=%q", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(name, "archive") {
				archive, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
				if err != nil {
					t.Fatal(err)
				}
				if len(archive.File) != 1 || archive.File[0].Name != "file.txt" {
					t.Errorf("archive holds %d entries, want only file.txt", len(archive.File))
				}
			}
		})
	}
}
