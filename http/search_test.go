package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// A link that leads out of the scope cannot be stat'ed. Searching for its name
// used to report it without any information, which caused a panic.
func TestSearchSkipsLinksOutOfScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "match.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "match-link")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	key := []byte("test-signing-key")
	st := rootedUserStorage(t, users.Permissions{}, key, "/")
	req, _ := http.NewRequest(http.MethodGet, "/?query=match", http.NoBody)
	req.Header.Set("X-Auth", signToken(t, users.Permissions{}, key))
	rec := httptest.NewRecorder()
	handle(searchHandler, "", st, &settings.Server{Root: root}).ServeHTTP(rec, req)

	if got, want := strings.TrimSpace(rec.Body.String()), `{"dir":false,"path":"match.txt"}`; rec.Code != http.StatusOK || got != want {
		t.Errorf("status = %d, body = %q; want %q", rec.Code, got, want)
	}
}
