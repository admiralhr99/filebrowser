package files

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/afero"
)

// ScopedFs is an afero.Fs that confines every operation to a base directory and
// refuses to follow a symbolic link whose on-disk target resolves outside that
// base. It wraps an *afero.BasePathFs — which already provides the lexical
// confinement — and adds a per-operation scope check on every call that would
// dereference a symlink at the OS layer (open, stat, lstat, chmod, …).
//
// A link could be replaced between that check and the operation, by a command of
// the user or by any other program with access to the directory. Hence, the
// operation is then performed on the path that was checked, with all of its
// links resolved, and relative to a handle of the base directory: see enter.
type ScopedFs struct {
	base *afero.BasePathFs
	// parent is the filesystem that base is a directory of, if that is confined
	// too. Whoever can change the files in there can also replace base.
	parent *ScopedFs
}

var (
	_ afero.Fs      = (*ScopedFs)(nil)
	_ afero.Lstater = (*ScopedFs)(nil)
)

// maxSymlinkHops bounds how many dangling symlinks within() will follow before
// giving up, so a pathological chain cannot loop forever. It mirrors the kernel
// MAXSYMLINKS limit; the operation is rejected once the bound is exceeded.
const maxSymlinkHops = 255

func NewScopedFs(source afero.Fs, path string) *ScopedFs {
	parent, ok := source.(*ScopedFs)
	if ok {
		source = parent.base
	}
	return &ScopedFs{base: afero.NewBasePathFs(source, path).(*afero.BasePathFs), parent: parent}
}

// NewFs builds a user filesystem rooted at path. When followExternal is true it
// returns a bare BasePathFs, so symlinks whose target resolves outside the scope
// are followed; otherwise it returns a ScopedFs that refuses to follow them.
func NewFs(source afero.Fs, path string, followExternal bool) afero.Fs {
	if followExternal {
		return afero.NewBasePathFs(source, path)
	}
	return NewScopedFs(source, path)
}

// BasePath returns the underlying *afero.BasePathFs of a user filesystem built
// by NewFs, whether it is a *ScopedFs or a bare *afero.BasePathFs, or nil if it
// is neither.
func BasePath(fs afero.Fs) *afero.BasePathFs {
	switch f := fs.(type) {
	case *ScopedFs:
		return f.BasePathFs()
	case *afero.BasePathFs:
		return f
	}
	return nil
}

// BasePathFs returns the underlying *afero.BasePathFs.
func (s *ScopedFs) BasePathFs() *afero.BasePathFs { return s.base }

// RealPath resolves a scoped path to the real on-disk path by delegating to
// the underlying BasePathFs. This is needed by callers that need the actual
// filesystem path (e.g. disk.UsageWithContext).
func (s *ScopedFs) RealPath(name string) (string, error) {
	return s.base.RealPath(name)
}

// guard returns an error if name's on-disk target resolves outside the scope.
func (s *ScopedFs) guard(name string) error {
	ok, err := s.within(name)
	if err != nil {
		return err
	}
	if !ok {
		return os.ErrPermission
	}
	return nil
}

// within reports whether the on-disk target of p — after resolving any symbolic
// links — stays within the scoped root. It exists to stop a symlink that lives
// lexically inside the scope but points outside it from being followed for
// reads, writes, or shares.
//
// Paths that do not exist yet (e.g. a brand-new file being created) are
// validated against their nearest existing ancestor, so legitimate new files
// are always allowed. A dangling symlink — a link whose target does not exist
// yet — is the exception: it is followed to where it points and validated
// there, so a write cannot dereference the link to create a file outside the
// scope.
func (s *ScopedFs) within(p string) (bool, error) {
	root, err := filepath.EvalSymlinks(afero.FullBaseFsPath(s.base, "/"))
	if err != nil {
		return false, err
	}

	resolved, _, err := resolveTarget(afero.FullBaseFsPath(s.base, p))
	if err != nil {
		return false, err
	}

	return isWithin(root, resolved), nil
}

// resolveTarget resolves every symbolic link in target, an absolute on-disk
// path, and returns where an operation on it would actually land: resolved is
// the deepest part that exists, and rest the remainder that does not exist yet
// (empty when target exists).
func resolveTarget(target string) (resolved, rest string, err error) {
	resolved, err = filepath.EvalSymlinks(target)
	// When target does not resolve, work out where the operation would actually
	// land. A non-existent regular path resolves to the file that would be
	// created inside its containing directory, so walk up to the nearest
	// existing ancestor and validate that. But when target itself is a dangling
	// symlink, follow it one level instead: validating its lexical parent would
	// wrongly accept a link pointing outside the scope, letting a write follow
	// the link and create the file out of bounds.
	for hops := 0; errors.Is(err, fs.ErrNotExist); {
		if fi, lerr := os.Lstat(target); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", "", os.ErrPermission
			}
			dest, rerr := os.Readlink(target)
			if rerr != nil {
				return "", "", rerr
			}
			if !filepath.IsAbs(dest) {
				// Resolve the link relative to the directory that really contains
				// it, not its lexical parent: a symlinked ancestor could otherwise
				// shift the computed target back into scope while the real write
				// lands outside it. The parent is guaranteed to resolve here
				// because os.Lstat above already traversed it.
				base, berr := filepath.EvalSymlinks(filepath.Dir(target))
				if berr != nil {
					return "", "", berr
				}
				dest = filepath.Join(base, dest)
			}
			target = filepath.Clean(dest)
		} else {
			parent := filepath.Dir(target)
			if parent == target {
				break
			}
			rest = filepath.Join(filepath.Base(target), rest)
			target = parent
		}
		resolved, err = filepath.EvalSymlinks(target)
	}
	if err != nil {
		return "", "", err
	}
	return resolved, rest, nil
}

// isWithin reports whether path, already resolved, is root or lies below it.
func isWithin(root, path string) bool {
	// Compare against root with a trailing separator so a sibling like
	// "/srvother" is not treated as being inside "/srv". When root is itself the
	// filesystem boundary (e.g. "/"), it already ends in a separator, so avoid
	// producing "//" — which no path would match — and accept any path under it.
	prefix := root
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}

	return path == root || strings.HasPrefix(path, prefix)
}

// ResolvePath returns the on-disk path that name in fsys, a filesystem built by
// NewFs, refers to once every symbolic link is resolved. Components that do not
// exist yet are kept as they are.
func ResolvePath(fsys afero.Fs, name string) (string, error) {
	base := BasePath(fsys)
	if base == nil {
		return "", os.ErrInvalid
	}

	resolved, rest, err := resolveTarget(afero.FullBaseFsPath(base, name))
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, rest), nil
}

// CanonicalPath returns the virtual path, "/"-separated and relative to the
// root of fsys, that name refers to once every symbolic link is resolved. It
// differs from name when a link inside the scope is an alias for another path
// in it. ok is false when the path does not resolve or lands outside the scope,
// in which case it has no other name within it.
func CanonicalPath(fsys afero.Fs, name string) (canonical string, ok bool) {
	root, err := ResolvePath(fsys, "/")
	if err != nil {
		return "", false
	}

	resolved, err := ResolvePath(fsys, name)
	if err != nil || !isWithin(root, resolved) {
		return "", false
	}

	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return "", false
	}
	return path.Join("/", filepath.ToSlash(rel)), true
}

// usesRoot tells whether operations are performed relative to a handle. Windows
// is left out: os.Root refuses junctions, including those to mounted volumes,
// which are not taken for links here. Creating links takes privileges there.
const usesRoot = runtime.GOOS != "windows"

// enter checks name like guard does. It returns a handle of the directory that
// the operation has to stay in, which the caller closes, and the path of name in
// there. No component of it is a link, so if one turns up it has been swapped in
// since, and os.Root refuses to follow it to anywhere else.
//
// The last component is only resolved if follow is set. It is not for operations
// that apply to a link itself.
//
// The directories on the way have to be readable: being allowed to enter them,
// as with mode 0711, is not enough for os.Root.
func (s *ScopedFs) enter(name string, follow bool) (root *os.Root, rel string, err error) {
	base := afero.FullBaseFsPath(s.base, "/")
	dir, err := filepath.EvalSymlinks(base)
	if err != nil {
		return nil, "", err
	}

	path := afero.FullBaseFsPath(s.base, name)
	resolved, rest, err := resolveTarget(path)
	if err != nil {
		return nil, "", err
	}
	if !isWithin(dir, resolved) {
		return nil, "", os.ErrPermission
	}

	if !follow && path != base {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if resolved, rest, err = resolveTarget(filepath.Dir(path)); err != nil {
				return nil, "", err
			}
			rest = filepath.Join(rest, filepath.Base(path))
		}
	}
	target := filepath.Join(resolved, rest)
	if !isWithin(dir, target) {
		return nil, "", os.ErrPermission
	}

	// The base is a file when only that is shared.
	if info, err := os.Lstat(dir); err != nil {
		return nil, "", err
	} else if !info.IsDir() {
		dir = filepath.Dir(dir)
	}

	if rel, err = filepath.Rel(dir, target); err != nil {
		return nil, "", err
	}
	root, err = s.openRoot(dir)
	return root, rel, err
}

// openRoot opens dir, a resolved path that is the base directory or contains it
// if that is a file. It has to be inside of the parent.
func (s *ScopedFs) openRoot(dir string) (*os.Root, error) {
	if s.parent == nil {
		return os.OpenRoot(dir)
	}

	parentDir, err := filepath.EvalSymlinks(afero.FullBaseFsPath(s.parent.base, "/"))
	if err != nil {
		return nil, err
	}
	if !isWithin(parentDir, dir) {
		return nil, os.ErrPermission
	}
	rel, err := filepath.Rel(parentDir, dir)
	if err != nil {
		return nil, err
	}

	parent, err := s.parent.openRoot(parentDir)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return parent.OpenRoot(rel)
}

// do performs an operation on name, see enter. On systems without os.Root, that
// is fallback.
func (s *ScopedFs) do(name string, follow bool, op func(root *os.Root, rel string) error, fallback func() error) error {
	if !usesRoot {
		if err := s.guard(name); err != nil {
			return err
		}
		return fallback()
	}

	root, rel, err := s.enter(name, follow)
	if err != nil {
		return err
	}
	defer root.Close()
	return op(root, rel)
}

// scopedFile is a file with the name that it was opened by.
type scopedFile struct {
	*os.File
	name string
}

func (f *scopedFile) Name() string { return f.name }

func (s *ScopedFs) Create(name string) (afero.File, error) {
	return s.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
}

func (s *ScopedFs) Mkdir(name string, perm os.FileMode) error {
	return s.do(name, false, func(root *os.Root, rel string) error {
		if err := root.Mkdir(rel, perm.Perm()); err != nil {
			return err
		}
		return addSticky(root, rel, perm)
	}, func() error {
		return s.base.Mkdir(name, perm)
	})
}

func (s *ScopedFs) MkdirAll(path string, perm os.FileMode) error {
	return s.do(path, true, func(root *os.Root, rel string) error {
		if _, err := root.Stat(rel); err == nil {
			return root.MkdirAll(rel, perm.Perm())
		}
		if err := root.MkdirAll(rel, perm.Perm()); err != nil {
			return err
		}
		return addSticky(root, rel, perm)
	}, func() error {
		return s.base.MkdirAll(path, perm)
	})
}

// addSticky sets the sticky bit of a new directory if it is part of perm. It is
// the only one besides the permissions that creating a directory takes into
// account, but os.Root does not accept any others.
func addSticky(root *os.Root, dir string, perm os.FileMode) error {
	if perm&os.ModeSticky == 0 {
		return nil
	}
	info, err := root.Stat(dir)
	if err != nil {
		return err
	}
	return root.Chmod(dir, info.Mode()|os.ModeSticky)
}

func (s *ScopedFs) Open(name string) (afero.File, error) {
	return s.OpenFile(name, os.O_RDONLY, 0)
}

func (s *ScopedFs) OpenFile(name string, flag int, perm os.FileMode) (file afero.File, err error) {
	err = s.do(name, true, func(root *os.Root, rel string) error {
		f, err := openInRoot(root, rel, flag, perm.Perm())
		if err != nil {
			return err
		}
		file = &scopedFile{File: f, name: name}
		return nil
	}, func() (err error) {
		file, err = s.base.OpenFile(name, flag, perm)
		return err
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (s *ScopedFs) Remove(name string) error {
	return s.do(name, false, func(root *os.Root, rel string) error {
		return root.Remove(rel)
	}, func() error {
		return s.base.Remove(name)
	})
}

func (s *ScopedFs) RemoveAll(path string) error {
	return s.do(path, false, func(root *os.Root, rel string) error {
		return root.RemoveAll(rel)
	}, func() error {
		return s.base.RemoveAll(path)
	})
}

func (s *ScopedFs) Rename(oldname, newname string) error {
	if !usesRoot {
		if err := s.guard(oldname); err != nil {
			return err
		}
		if err := s.guard(newname); err != nil {
			return err
		}
		return s.base.Rename(oldname, newname)
	}

	from, oldRel, err := s.enter(oldname, false)
	if err != nil {
		return err
	}
	defer from.Close()
	to, newRel, err := s.enter(newname, false)
	if err != nil {
		return err
	}
	defer to.Close()

	// Both are the same directory, unless it was replaced in between. Then, there
	// is nothing at the old path, or something that is in the scope as well.
	return from.Rename(oldRel, newRel)
}

func (s *ScopedFs) Stat(name string) (info os.FileInfo, err error) {
	err = s.do(name, true, func(root *os.Root, rel string) error {
		checked, err := root.Stat(rel)
		if err != nil {
			return err
		}
		info = checked
		if filepath.Base(rel) == filepath.Base(name) {
			return nil
		}

		// It was opened by the name of what a link leads to, but has to be
		// reported by its own. Wrapping it instead would break os.SameFile.
		if info, err = s.base.Stat(name); err != nil {
			return err
		}
		if !os.SameFile(info, checked) {
			return os.ErrPermission
		}
		return nil
	}, func() (err error) {
		info, err = s.base.Stat(name)
		return err
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

func (s *ScopedFs) Name() string { return "ScopedFs" }

func (s *ScopedFs) Chmod(name string, mode os.FileMode) error {
	return s.do(name, true, func(root *os.Root, rel string) error {
		return root.Chmod(rel, mode)
	}, func() error {
		return s.base.Chmod(name, mode)
	})
}

func (s *ScopedFs) Chown(name string, uid, gid int) error {
	return s.do(name, true, func(root *os.Root, rel string) error {
		return root.Chown(rel, uid, gid)
	}, func() error {
		return s.base.Chown(name, uid, gid)
	})
}

func (s *ScopedFs) Chtimes(name string, atime, mtime time.Time) error {
	return s.do(name, true, func(root *os.Root, rel string) error {
		return root.Chtimes(rel, atime, mtime)
	}, func() error {
		return s.base.Chtimes(name, atime, mtime)
	})
}

func (s *ScopedFs) LstatIfPossible(name string) (info os.FileInfo, lstat bool, err error) {
	err = s.do(name, false, func(root *os.Root, rel string) (err error) {
		// The base directory is not known by its own name in there.
		if rel == "." {
			info, lstat, err = s.base.LstatIfPossible(name)
			return err
		}
		info, err = root.Lstat(rel)
		lstat = true
		return err
	}, func() (err error) {
		info, lstat, err = s.base.LstatIfPossible(name)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return info, lstat, nil
}
