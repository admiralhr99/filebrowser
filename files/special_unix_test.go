//go:build unix

package files

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Special files were only looked for before opening one, which then blocked if a
// named pipe had taken the place of the file: every such request was lost.
func TestScopedFsDoesNotBlockOnSwappedPipe(t *testing.T) {
	scope := t.TempDir()
	path := filepath.Join(scope, "file")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = syscall.Mkfifo(path+".new", 0o644)
				_ = os.Rename(path+".new", path)
				_ = os.WriteFile(path+".new", nil, 0o644)
				_ = os.Rename(path+".new", path)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()

	fs := NewScopedFs(NewOsFs(), scope)
	opened := 0
	for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); {
		for _, flag := range []int{os.O_RDONLY, os.O_WRONLY, os.O_RDWR} {
			done := make(chan bool, 1)
			go func() {
				f, err := fs.OpenFile("/file", flag, 0)
				if err == nil {
					_ = f.Close()
				}
				done <- err == nil
			}()
			select {
			case ok := <-done:
				if ok {
					opened++
				}
			case <-time.After(5 * time.Second):
				t.Fatal("VULNERABLE: opening the file blocks")
			}
		}
	}
	if opened == 0 {
		t.Error("the file was never opened")
	}
}
