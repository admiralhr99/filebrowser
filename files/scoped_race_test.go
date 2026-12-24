package files

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/afero"
)

// swapLinks keeps replacing link, which leads to each of the targets in turn.
func swapLinks(t *testing.T, link string, targets ...string) {
	t.Helper()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				_ = os.Symlink(targets[i%len(targets)], link+".new")
				_ = os.Rename(link+".new", link)
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-stopped })
}

// Whether a path leads out of the scope was checked before the operation, which
// then followed the links again: replacing one in between, by a command or with
// other access to the directory, gave access to all files of the server.
func TestScopedFsDoesNotFollowSwappedLinks(t *testing.T) {
	if !usesRoot {
		t.Skip("not supported on this system")
	}

	const secret = "content of outside"
	setup := func(t *testing.T) (scope, outside string) {
		t.Helper()
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		scope, outside = filepath.Join(base, "scope"), filepath.Join(base, "outside")
		for dir, content := range map[string]string{filepath.Join(scope, "real"): "own", outside: secret} {
			if err := os.MkdirAll(filepath.Join(dir, "dir"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"file", "dir/file"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		return scope, outside
	}
	// read reports whether file in fs was read, and fails if it is the secret.
	read := func(t *testing.T, fs afero.Fs, file string) bool {
		t.Helper()
		f, err := fs.Open(file)
		if err != nil {
			return false
		}
		defer f.Close()
		content, err := io.ReadAll(f)
		if string(content) == secret {
			t.Fatal("VULNERABLE: read a file outside of the scope")
		}
		return err == nil
	}

	for name, op := range map[string]func(t *testing.T, fs afero.Fs) bool{
		"read": func(t *testing.T, fs afero.Fs) bool { return read(t, fs, "/link/file") },
		"write": func(_ *testing.T, fs afero.Fs) bool {
			return afero.WriteFile(fs, "/link/file", []byte("x"), 0o644) == nil
		},
		"create": func(_ *testing.T, fs afero.Fs) bool {
			return afero.WriteFile(fs, "/link/new", []byte("x"), 0o644) == nil
		},
		"create directory": func(_ *testing.T, fs afero.Fs) bool { return fs.MkdirAll("/link/new/sub", 0o755) == nil },
		"change mode":      func(_ *testing.T, fs afero.Fs) bool { return fs.Chmod("/link/file", 0o600) == nil },
		"delete": func(_ *testing.T, fs afero.Fs) bool {
			_ = afero.WriteFile(fs, "/real/file", nil, 0o644)
			return fs.Remove("/link/file") == nil
		},
		"delete directory": func(_ *testing.T, fs afero.Fs) bool { return fs.RemoveAll("/link/dir") == nil },
		"move out": func(_ *testing.T, fs afero.Fs) bool {
			_ = afero.WriteFile(fs, "/own", nil, 0o644)
			return fs.Rename("/own", "/link/new") == nil
		},
		"move in": func(_ *testing.T, fs afero.Fs) bool {
			_ = afero.WriteFile(fs, "/real/file", nil, 0o644)
			return fs.Rename("/link/file", "/moved") == nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scope, outside := setup(t)
			swapLinks(t, filepath.Join(scope, "link"), "real", outside)

			fs := NewScopedFs(NewOsFs(), scope)
			succeeded := 0
			for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); {
				if op(t, fs) {
					succeeded++
				}
				for _, file := range []string{"file", "dir/file"} {
					content, err := os.ReadFile(filepath.Join(outside, file))
					if err != nil || string(content) != secret {
						t.Fatalf("VULNERABLE: %s outside of the scope = %q, %v", file, content, err)
					}
				}
				if _, err := os.Lstat(filepath.Join(outside, "new")); err == nil {
					t.Fatal("VULNERABLE: created something outside of the scope")
				}
				if info, err := os.Stat(filepath.Join(outside, "file")); err != nil || info.Mode().Perm() != 0o644 {
					t.Fatalf("VULNERABLE: changed a file outside of the scope: %v, %v", info, err)
				}
			}
			if succeeded == 0 {
				t.Error("the operation never succeeded within the scope")
			}
		})
	}

	// The base directory of a share is a path in the scope of its owner.
	t.Run("share", func(t *testing.T) {
		t.Parallel()
		scope, outside := setup(t)
		swapLinks(t, filepath.Join(scope, "link"), "real", outside)

		owner := NewScopedFs(NewOsFs(), scope)
		succeeded := 0
		for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); {
			for share, file := range map[string]string{"/link": "/file", "/link/file": "/"} {
				if read(t, NewScopedFs(owner, share), file) {
					succeeded++
				}
			}
		}
		if succeeded == 0 {
			t.Error("the share was never accessible")
		}
	})
}

// What os.Root does differently must not show.
func TestScopedFsKeepsBehavior(t *testing.T) {
	scope := t.TempDir()
	fs := NewScopedFs(NewOsFs(), scope)

	if err := fs.MkdirAll("/a/b", os.ModeDir|os.ModeSticky|0o2755); err != nil {
		t.Fatal(err)
	}
	if err := afero.WriteFile(fs, "/a/b/file", []byte("x"), 0o2640); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"relative": "a/b", "absolute": filepath.Join(scope, "a", "b"), "dangling": "a/new",
	} {
		if err := os.Symlink(target, filepath.Join(scope, link)); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
	}

	if info, err := fs.Stat("/a/b"); err != nil || (usesRoot && info.Mode()&os.ModeSticky == 0) {
		t.Errorf("mode = %v, %v; want the sticky bit", info, err)
	}
	for _, link := range []string{"relative", "absolute"} {
		info, err := fs.Stat("/" + link)
		if err != nil || info.Name() != link || !info.IsDir() {
			t.Fatalf("%s: stat = %v, %v", link, info, err)
		}
		if target, err := fs.Stat("/a/b"); err != nil || !os.SameFile(info, target) {
			t.Errorf("%s is not the same as its target: %v", link, err)
		}
		if info, _, err := fs.LstatIfPossible("/" + link); err != nil || info.Mode()&os.ModeSymlink == 0 || info.Name() != link {
			t.Errorf("%s: lstat = %v, %v", link, info, err)
		}
		f, err := fs.Open("/" + link + "/file")
		if err != nil {
			t.Fatal(err)
		}
		if f.Name() != "/"+link+"/file" {
			t.Errorf("name = %s", f.Name())
		}
		_ = f.Close()
	}

	if err := afero.WriteFile(fs, "/dangling", []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(filepath.Join(scope, "a", "new")); err != nil || string(content) != "y" {
		t.Errorf("target of a dangling link = %q, %v", content, err)
	}

	// These apply to the link and not to where it leads.
	if err := fs.Rename("/relative", "/renamed"); err != nil {
		t.Error(err)
	}
	for _, link := range []string{"/renamed", "/absolute"} {
		if err := fs.RemoveAll(link); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(filepath.Join(scope, link)); !os.IsNotExist(err) {
			t.Errorf("%s was not deleted: %v", link, err)
		}
	}
	if _, err := fs.Stat("/a/b/file"); err != nil {
		t.Errorf("the target of a deleted link is gone: %v", err)
	}

	for name, err := range map[string]error{
		"stat":   func() error { _, err := fs.Stat("/missing/file"); return err }(),
		"open":   func() error { _, err := fs.Open("/missing/file"); return err }(),
		"rename": fs.Rename("/missing", "/other"),
		"remove": fs.Remove("/missing"),
	} {
		if !os.IsNotExist(err) {
			t.Errorf("%s of a missing file: %v", name, err)
		}
	}
	if err := fs.RemoveAll("/missing/file"); err != nil {
		t.Errorf("deleting a missing file: %v", err)
	}
}
