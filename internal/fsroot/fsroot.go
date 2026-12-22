// Package fsroot reads a Linux filesystem that is either the live system
// ("/") or a mounted image (for example /mnt/evidence). Paths passed in and
// returned are always paths as the target system sees them. Symlinks are
// resolved inside the root, so an absolute link in a mounted image such as
// /etc/systemd/system/x.service -> /lib/systemd/system/x.service reads the
// image's file and never the analyst's own.
package fsroot

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxRead caps how much of a single file is read for content analysis.
const MaxRead = 4 << 20

const maxHops = 40

var ErrLoop = errors.New("too many levels of symbolic links")

type FS struct {
	root string // host path of the target's "/"
}

// New returns an FS rooted at root. An empty root means "/".
func New(root string) (*FS, error) {
	if root == "" {
		root = "/"
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	return &FS{root: abs}, nil
}

// Root is the host path of the target root.
func (f *FS) Root() string { return f.root }

// Live reports whether the target is the running system.
func (f *FS) Live() bool { return f.root == "/" }

// Host converts a target path to a host path without resolving symlinks.
func (f *FS) Host(p string) string {
	p = path.Clean("/" + p)
	if f.Live() {
		return filepath.FromSlash(p)
	}
	return filepath.Join(f.root, filepath.FromSlash(p))
}

// Resolve follows symlinks in p, staying inside the root. When some component
// does not exist it returns the path resolved so far joined with the rest, and
// an error that satisfies errors.Is(err, fs.ErrNotExist).
func (f *FS) Resolve(p string) (string, error) {
	rest := splitPath(p)
	resolved := "/"
	hops := 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			resolved = path.Dir(resolved)
			continue
		}
		next := path.Join(resolved, c)
		fi, err := os.Lstat(f.Host(next))
		if err != nil {
			return path.Join(append([]string{next}, rest...)...), err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		hops++
		if hops > maxHops {
			return next, ErrLoop
		}
		target, err := os.Readlink(f.Host(next))
		if err != nil {
			return next, err
		}
		target = filepath.ToSlash(target)
		if strings.HasPrefix(target, "/") {
			resolved = "/"
		}
		rest = append(splitPath(target), rest...)
	}
	return resolved, nil
}

func splitPath(p string) []string {
	return strings.Split(strings.Trim(filepath.ToSlash(p), "/"), "/")
}

// resolveParent resolves every component but the last, so Lstat sees links.
func (f *FS) resolveParent(p string) (string, error) {
	p = path.Clean("/" + p)
	if p == "/" {
		return "/", nil
	}
	dir, err := f.Resolve(path.Dir(p))
	if err != nil {
		return "", err
	}
	return path.Join(dir, path.Base(p)), nil
}

func (f *FS) Stat(p string) (fs.FileInfo, error) {
	r, err := f.Resolve(p)
	if err != nil {
		return nil, err
	}
	return os.Stat(f.Host(r))
}

func (f *FS) Lstat(p string) (fs.FileInfo, error) {
	r, err := f.resolveParent(p)
	if err != nil {
		return nil, err
	}
	return os.Lstat(f.Host(r))
}

func (f *FS) Readlink(p string) (string, error) {
	r, err := f.resolveParent(p)
	if err != nil {
		return "", err
	}
	t, err := os.Readlink(f.Host(r))
	return filepath.ToSlash(t), err
}

// Open opens the resolved file for reading.
func (f *FS) Open(p string) (*os.File, error) {
	r, err := f.Resolve(p)
	if err != nil {
		return nil, err
	}
	return os.Open(f.Host(r))
}

// ReadFile reads at most MaxRead bytes. truncated reports whether there was more.
func (f *FS) ReadFile(p string) (data []byte, truncated bool, err error) {
	fh, err := f.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer fh.Close()
	data, err = io.ReadAll(io.LimitReader(fh, MaxRead+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > MaxRead {
		return data[:MaxRead], true, nil
	}
	return data, false, nil
}

// Exists reports whether p resolves to something.
func (f *FS) Exists(p string) bool {
	_, err := f.Stat(p)
	return err == nil
}

// Entry is a directory entry with its full target path.
type Entry struct {
	Path string
	Name string
	Info fs.FileInfo // from Lstat
}

// ReadDir lists dir (following symlinks to dir itself). Returned paths keep
// the caller's spelling of dir. Missing directories return no entries and no
// error. Entries are sorted by name.
func (f *FS) ReadDir(dir string) ([]Entry, error) {
	r, err := f.Resolve(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	des, err := os.ReadDir(f.Host(r))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]Entry, 0, len(des))
	for _, d := range des {
		fi, err := d.Info()
		if err != nil {
			continue
		}
		out = append(out, Entry{Path: path.Join(path.Clean("/"+dir), d.Name()), Name: d.Name(), Info: fi})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Files lists the non-directory entries of dir, following symlinks to decide
// what is a directory.
func (f *FS) Files(dir string) []Entry {
	ents, _ := f.ReadDir(dir)
	out := ents[:0]
	for _, e := range ents {
		if e.Info.IsDir() {
			continue
		}
		if e.Info.Mode()&fs.ModeSymlink != 0 {
			if st, err := f.Stat(e.Path); err == nil && st.IsDir() {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// Meta is stat information including ownership and change time.
type Meta struct {
	Mode  fs.FileMode
	Size  int64
	UID   int
	GID   int
	Nlink uint64
	MTime time.Time
	CTime time.Time
}

// MetaOf stats p (following symlinks).
func (f *FS) MetaOf(p string) (*Meta, error) {
	fi, err := f.Stat(p)
	if err != nil {
		return nil, err
	}
	m := &Meta{Mode: fi.Mode(), Size: fi.Size(), MTime: fi.ModTime(), UID: -1, GID: -1}
	fillSys(m, fi)
	return m, nil
}

// Walk walks dir without following symlinks. skip is asked about every
// directory; returning true prunes it. Unreadable directories are counted in
// the returned number and skipped.
func (f *FS) Walk(dir string, skip func(p string) bool, fn func(p string, d fs.DirEntry)) (unreadable int, err error) {
	r, err := f.Resolve(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	hostRoot := f.Host(r)
	err = filepath.WalkDir(hostRoot, func(hp string, d fs.DirEntry, err error) error {
		if err != nil {
			unreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(hostRoot, hp)
		tp := path.Join(r, filepath.ToSlash(rel))
		if d.IsDir() {
			if hp != hostRoot && skip != nil && skip(tp) {
				return fs.SkipDir
			}
			return nil
		}
		fn(tp, d)
		return nil
	})
	return unreadable, err
}
