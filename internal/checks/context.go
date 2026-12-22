// Package checks holds one function per persistence family. Each returns
// every entry it finds, scored.
package checks

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/ashvinctrl/yantra/internal/fsroot"
	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
	"github.com/ashvinctrl/yantra/internal/pkgdb"
)

type User struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

// Context is shared, read-mostly state for one scan.
type Context struct {
	FS    *fsroot.FS
	Pkg   *pkgdb.DB
	Users []User

	// RootUID is the uid that stands for root in the scanned tree: 0, or
	// the owner of /etc in an image extracted without root privileges.
	RootUID int

	mu    sync.Mutex
	notes []string
	hash  map[string]string
}

func NewContext(f *fsroot.FS) *Context {
	c := &Context{FS: f, Pkg: pkgdb.Load(f), hash: map[string]string{}}
	c.Users = c.loadUsers()
	if !f.Live() {
		if m, err := f.MetaOf("/etc"); err == nil && m.UID > 0 {
			c.RootUID = m.UID
			c.Note("files in this tree are owned by uid %d, not root (extracted without root?); ownership rules treat uid %d as root", m.UID, m.UID)
		}
	}
	return c
}

// Note records something the scan could not do, so the report can say so
// instead of implying the area is clean.
func (c *Context) Note(format string, a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	msg := fmt.Sprintf(format, a...)
	for _, n := range c.notes {
		if n == msg {
			return
		}
	}
	c.notes = append(c.notes, msg)
}

func (c *Context) Notes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]string(nil), c.notes...)
	sort.Strings(out)
	return out
}

func (c *Context) loadUsers() []User {
	var out []User
	c.Lines("/etc/passwd", func(_ int, l string) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			return
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			return
		}
		out = append(out, User{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6]})
	})
	return out
}

// Homes returns each distinct, existing home directory once, with the first
// user that has it.
func (c *Context) Homes() []User {
	seen := map[string]bool{}
	var out []User
	for _, u := range c.Users {
		h := path.Clean(u.Home)
		if h == "/" || h == "." || seen[h] || h == "/nonexistent" {
			continue
		}
		if st, err := c.FS.Stat(h); err != nil || !st.IsDir() {
			continue
		}
		seen[h] = true
		out = append(out, u)
	}
	return out
}

// Lines calls fn for every line of p with its 1-based number.
func (c *Context) Lines(p string, fn func(n int, line string)) bool {
	fh, err := c.FS.Open(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.Note("could not read %s: %v", p, err)
		}
		return false
	}
	defer fh.Close()
	sc := bufio.NewScanner(io.LimitReader(fh, fsroot.MaxRead))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		fn(n, sc.Text())
	}
	return true
}

// LogicalLines joins backslash-continued lines, as cron, systemd and shells
// do, and reports the number of the first physical line.
func (c *Context) LogicalLines(p string, fn func(n int, line string)) bool {
	var buf strings.Builder
	start := 0
	ok := c.Lines(p, func(n int, l string) {
		if buf.Len() == 0 {
			start = n
		}
		if strings.HasSuffix(l, "\\") {
			buf.WriteString(strings.TrimSuffix(l, "\\"))
			buf.WriteByte(' ')
			return
		}
		buf.WriteString(l)
		fn(start, buf.String())
		buf.Reset()
	})
	if buf.Len() > 0 {
		fn(start, buf.String())
	}
	return ok
}

// File builds metadata for p: existence, mode, owner, times, sha256 and
// package verification.
func (c *Context) File(p string) *model.FileInfo {
	fi := &model.FileInfo{Path: p, UID: -1, GID: -1}
	m, err := c.FS.MetaOf(p)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.Note("could not stat %s: %v", p, err)
		}
		return fi
	}
	fi.Exists = true
	fi.Mode = m.Mode.String()
	fi.UID, fi.GID = m.UID, m.GID
	fi.Size = m.Size
	fi.MTime = m.MTime.UTC()
	if !m.CTime.IsZero() {
		fi.CTime = m.CTime.UTC()
	}
	resolved, _ := c.FS.Resolve(p)
	if m.Mode.IsRegular() {
		fi.SHA256 = c.sha256(resolved)
	}
	c.Pkg.Verify(fi, resolved)
	return fi
}

func (c *Context) sha256(resolved string) string {
	c.mu.Lock()
	if s, ok := c.hash[resolved]; ok {
		c.mu.Unlock()
		return s
	}
	c.mu.Unlock()
	fh, err := c.FS.Open(resolved)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.Note("could not hash %s: %v", resolved, err)
		}
		return ""
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return ""
	}
	s := hex.EncodeToString(h.Sum(nil))
	c.mu.Lock()
	c.hash[resolved] = s
	c.mu.Unlock()
	return s
}

// ScoreFile applies the per-file rules shared by every check to a file that
// is itself a persistence location or is run from one.
//   - runsAsRoot: the file is executed or read by root, so writability by
//     anyone else is a privilege escalation as well as persistence.
func (c *Context) ScoreFile(f *model.Finding, fi *model.FileInfo, runsAsRoot bool) {
	if fi == nil {
		return
	}
	if !fi.Exists {
		return
	}
	switch fi.PkgStatus {
	case model.PkgModified:
		f.Raise(model.High, fmt.Sprintf("%s differs from the copy shipped by package %s", fi.Path, fi.Package))
	}
	if heur.InTempDir(fi.Path) {
		f.Raise(model.High, fi.Path+" lives in a world-writable temp directory")
	}
	// Permission rules need real Unix metadata; UID is -1 when the platform
	// running yantra cannot report it.
	if runsAsRoot && fi.UID >= 0 && strings.HasPrefix(fi.Mode, "-") {
		mode := parseMode(fi.Mode)
		if mode&0o002 != 0 {
			f.Raise(model.High, fi.Path+" is world-writable, so any local user can change what root runs")
		}
		if !c.rootOwned(fi.UID) {
			f.Raise(model.Medium, fmt.Sprintf("%s is owned by uid %d, not root, but root runs it", fi.Path, fi.UID))
		}
		if dir := path.Dir(fi.Path); dir != "/" {
			if dm, err := c.FS.MetaOf(dir); err == nil && dm.Mode.Perm()&0o002 != 0 && dm.Mode&fs.ModeSticky == 0 {
				f.Raise(model.High, dir+" is world-writable without the sticky bit, so anyone can replace "+path.Base(fi.Path))
			}
		}
	}
}

// rootOwned reports whether uid counts as root in the scanned tree.
func (c *Context) rootOwned(uid int) bool { return uid == 0 || c.RootUID > 0 && uid == c.RootUID }

// parseMode turns the permission part of fs.FileMode.String() back into bits.
func parseMode(s string) fs.FileMode {
	if len(s) < 9 {
		return 0
	}
	perm := s[len(s)-9:]
	var m fs.FileMode
	for i, ch := range perm {
		if ch != '-' {
			m |= 1 << uint(8-i)
		}
	}
	return m
}

// Command scores a command line run from a persistence location: the text
// itself, every absolute path it mentions, and the content of scripts it
// runs. It returns metadata for the referenced files.
func (c *Context) Command(f *model.Finding, cmd string, runsAsRoot bool) {
	c.command(f, cmd, runsAsRoot, false)
}

// command is Command; inScript marks a line from a script body, where a
// missing program is usually guarded ("[ -x /bin/plymouth ] && ...") and so
// is not worth reporting.
func (c *Context) command(f *model.Finding, cmd string, runsAsRoot, inScript bool) {
	for _, h := range heur.Text(cmd) {
		f.Raise(h.Severity, h.Reason)
	}
	first := heur.FirstWord(cmd)
	script := heur.ScriptArg(cmd)
	for _, p := range heur.Paths(cmd) {
		fi := c.File(p)
		if !fi.Exists {
			if p == first && !inScript {
				f.Raise(model.Low, p+" is run but does not exist")
				f.Targets = append(f.Targets, fi)
			}
			continue
		}
		st, err := c.FS.Stat(p)
		if err != nil || st.IsDir() {
			continue
		}
		f.Targets = append(f.Targets, fi)
		if p == first || p == script || st.Mode()&0o111 != 0 {
			c.ScoreFile(f, fi, runsAsRoot)
			if h := heur.HiddenComponent(p); h != "" {
				f.Raise(model.Medium, fmt.Sprintf("runs %s from a hidden path component (%s)", p, h))
			}
			if fi.PkgStatus == model.PkgUnowned && p == first && isSystemBinDir(p) {
				f.Raise(model.Medium, p+" is in a system directory but no installed package owns it")
			}
			c.ScanScript(f, p)
		}
	}
}

func isSystemBinDir(p string) bool {
	switch path.Dir(p) {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/usr/lib", "/usr/libexec":
		return true
	}
	return false
}

// ScanScript scores the content of p when it is a text script.
func (c *Context) ScanScript(f *model.Finding, p string) {
	data, _, err := c.FS.ReadFile(p)
	if err != nil || len(data) == 0 || pkgdb.IsELF(data) {
		return
	}
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return
	}
	for _, h := range heur.Text(string(data)) {
		f.Raise(h.Severity, "script "+p+": "+h.Reason)
	}
}

// Finish fills derived fields. Every check ends with it.
func Finish(fs []model.Finding) []model.Finding {
	for i := range fs {
		fs[i].SetID()
	}
	return fs
}

func isComment(l string) bool {
	t := strings.TrimSpace(l)
	return t == "" || strings.HasPrefix(t, "#")
}
