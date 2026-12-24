package files

import (
	"errors"
	"os"
	"syscall"

	"github.com/spf13/afero"
)

// specialModes are the types of files whose open, read or write can block for
// as long as nobody serves the other end, or never come to an end.
const specialModes = os.ModeNamedPipe | os.ModeSocket | os.ModeDevice | os.ModeCharDevice

// IsSpecial reports whether mode is that of a named pipe, a socket or a device.
func IsSpecial(mode os.FileMode) bool {
	return mode&specialModes != 0
}

// noSpecialFs is an afero.OsFs that refuses to open special files. Merely
// opening a named pipe blocks until something opens the other end, so a single
// one inside a scope could otherwise tie up every request that reaches it.
type noSpecialFs struct {
	afero.OsFs
}

// NewOsFs returns the operating system's filesystem without its special files:
// they are still listed, and can be renamed and deleted, but not opened.
func NewOsFs() afero.Fs {
	return &noSpecialFs{}
}

func (f *noSpecialFs) Open(name string) (afero.File, error) {
	if err := refuseSpecial(name); err != nil {
		return nil, err
	}
	return f.OsFs.Open(name)
}

func (f *noSpecialFs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	if err := refuseSpecial(name); err != nil {
		return nil, err
	}
	return f.OsFs.OpenFile(name, flag, perm)
}

func (f *noSpecialFs) Create(name string) (afero.File, error) {
	if err := refuseSpecial(name); err != nil {
		return nil, err
	}
	return f.OsFs.Create(name)
}

// refuseSpecial returns an error if name is, or links to, a special file.
func refuseSpecial(name string) error {
	// A file that cannot be stat'ed is left for the operation itself to report.
	info, err := os.Stat(name)
	if err == nil && IsSpecial(info.Mode()) {
		return &os.PathError{Op: "open special file", Path: name, Err: os.ErrPermission}
	}
	return nil
}

// openInRoot is root.OpenFile for anything but special files. It tells by the
// file it has opened, as the one at that path can be replaced at any time.
func openInRoot(root *os.Root, name string, flag int, perm os.FileMode) (*os.File, error) {
	special := &os.PathError{Op: "open special file", Path: name, Err: os.ErrPermission}

	file, err := root.OpenFile(name, flag|nonBlock, perm)
	if errors.Is(err, syscall.EAGAIN) {
		// Another program holds a lease on the file, such as Samba. Unlike others,
		// regular files can be waited for.
		if info, err := root.Stat(name); err != nil || IsSpecial(info.Mode()) {
			return nil, special
		}
		file, err = root.OpenFile(name, flag, perm)
	}
	if errors.Is(err, syscall.ENXIO) {
		return nil, special // There is nobody at the other end.
	}
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err == nil && IsSpecial(info.Mode()) {
		err = special
	}
	if err == nil {
		err = clearNonBlock(file)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
