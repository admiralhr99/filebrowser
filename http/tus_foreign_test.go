package fbhttp

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/users"
)

// The server only remembered the path of an unfinished upload. Whoever had
// started one kept access to any file that was put there afterwards, and that
// file was deleted once the upload expired.
func TestTusUploadsEndWhenFileIsReplaced(t *testing.T) {
	const content = "content of someone else"
	replace := map[string]func(path string) error{
		"overwritten": func(path string) error { return os.WriteFile(path, []byte(content), 0o600) },
		"replaced": func(path string) error {
			if err := os.WriteFile(path+"2", []byte(content), 0o600); err != nil {
				return err
			}
			return os.Rename(path+"2", path)
		},
		"of the same size": func(path string) error {
			if err := os.WriteFile(path, []byte(content[:4]), 0o600); err != nil {
				return err
			}
			later := time.Now().Add(time.Minute)
			return os.Chtimes(path, later, later)
		},
	}

	for name, replace := range replace {
		t.Run(name, func(t *testing.T) {
			f := newTusTestFixtureFor(t, users.Permissions{Create: true})
			path := filepath.Join(f.scope, "file")
			url := f.create(t, "file", 1000)
			if res, _ := f.patch(t, url, 0, []byte("mine")); res.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d", res.StatusCode)
			}

			if err := replace(path); err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			check := func(what string) {
				t.Helper()
				if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
					t.Errorf("VULNERABLE: %s: content = %q, %v; want %q", what, got, err, want)
				}
			}

			if res, _ := f.patch(t, url, len(want), []byte("appended")); res.StatusCode != http.StatusForbidden {
				t.Errorf("status = %d, want %d", res.StatusCode, http.StatusForbidden)
			}
			check("appended")

			f.expire(t, "/file")
			check("expired")
		})
	}
}

func TestTusUploadsAreDeletedWhenTheyExpire(t *testing.T) {
	for name, chunks := range map[string]int{"empty": 0, "started": 1, "continued": 3} {
		t.Run(name, func(t *testing.T) {
			f := newTusTestFixture(t)
			url := f.create(t, "file", 1000)
			for i := range chunks {
				if res, _ := f.patch(t, url, 4*i, []byte("mine")); res.StatusCode != http.StatusNoContent {
					t.Fatalf("status = %d", res.StatusCode)
				}
			}
			path := filepath.Join(f.scope, "file")
			f.expire(t, "/file")
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("the upload is still there: %v", err)
			}
		})
	}
}

// expire does what happens when nothing is uploaded for a while.
func (f *tusTestFixture) expire(t *testing.T, path string) {
	t.Helper()
	item := f.cache.cache.Get(path)
	if item == nil {
		t.Fatal("there is no upload")
	}
	if err := item.Value().remove(); err != nil {
		t.Fatal(err)
	}
}
