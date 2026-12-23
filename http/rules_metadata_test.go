package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// The rules have to hold for everything that reveals a path, not only for what
// serves its content.
func TestRulesHideDeniedPaths(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"private/hidden", "public", "video/subs"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"public/seen.txt", "video/film.mp4", "video/film.en.srt", "video/film.hidden.srt", "video/subs/hidden.srt"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	key := []byte("test-signing-key")
	perm := users.Permissions{Share: true, Download: true}
	st := rootedUserStorage(t, perm, key, "/")
	if err := st.Settings.Save(&settings.Settings{Key: key, Rules: []rules.Rule{
		// Matches the directory only, not what it contains.
		{Regex: true, Regexp: &rules.Regexp{Raw: "^/private/?$"}},
		{Path: "/video/film.hidden.srt"},
		{Path: "/video/subs"},
	}}); err != nil {
		t.Fatal(err)
	}

	testCases := map[string]struct {
		handler handleFunc
		method  string
		url     string
		status  int
		contain string
	}{
		"recursive listing of a denied directory":    {resourceGetRecursiveHandler, http.MethodGet, "/private", http.StatusForbidden, ""},
		"recursive listing with a trailing slash":    {resourceGetRecursiveHandler, http.MethodGet, "/private/", http.StatusForbidden, ""},
		"recursive listing of an allowed directory":  {resourceGetRecursiveHandler, http.MethodGet, "/public", http.StatusOK, "/public/seen.txt"},
		"recursive listing of the root":              {resourceGetRecursiveHandler, http.MethodGet, "/", http.StatusOK, "/public/seen.txt"},
		"share of a denied directory":                {sharePostHandler, http.MethodPost, "/private", http.StatusForbidden, ""},
		"share of a denied path that does not exist": {sharePostHandler, http.MethodPost, "/video/subs/missing", http.StatusForbidden, ""},
		"share of an allowed directory":              {sharePostHandler, http.MethodPost, "/public", http.StatusOK, `"path":"/public"`},
		"subtitles of a video":                       {resourceGetHandler, http.MethodGet, "/video/film.mp4", http.StatusOK, `"subtitles":["/video/film.en.srt"]`},
		"subtitles in a listing":                     {resourceGetHandler, http.MethodGet, "/video/", http.StatusOK, `"subtitles":["/video/film.en.srt"]`},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, tc.url, strings.NewReader("{}"))
			req.Header.Set("X-Auth", signToken(t, perm, key))
			rec := httptest.NewRecorder()
			handle(tc.handler, "", st, &settings.Server{Root: root}).ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d; body=%q", rec.Code, tc.status, rec.Body.String())
			}
			if body := rec.Body.String(); !strings.Contains(body, tc.contain) || strings.Contains(body, "hidden") {
				t.Errorf("VULNERABLE: body = %q, want it to contain %q and nothing hidden", body, tc.contain)
			}
		})
	}
}
