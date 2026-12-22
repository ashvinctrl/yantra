// Package pkgdb answers "which package installed this file, and is it still
// the file the package shipped?" from the target's own package database, so
// it works the same on a live host and on a mounted image. dpkg (Debian,
// Ubuntu), apk (Alpine), pacman (Arch) and rpm (Fedora, RHEL 9 and
// rebuilds, RHEL 8 and older, openSUSE) are read directly, with no package
// tools needed. Where the database cannot be read every ownership check
// reports "unknown" rather than guessing.
package pkgdb

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"io"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/ashvinctrl/yantra/internal/fsroot"
	"github.com/ashvinctrl/yantra/internal/model"
)

type entry struct {
	pkg      string
	sum      string // hex digest; empty if unknown
	algo     uint8  // rpm digest algorithm; 0 means the database's default
	conffile bool
	nonreg   bool // the package installs a symlink or directory here, not a regular file
}

type DB struct {
	Kind   string // "dpkg", "apk", "pacman", "rpm" or "none"
	fs     *fsroot.FS
	files  map[string]entry
	merged bool // /bin -> usr/bin style merged-/usr layout
	newSum func() hash.Hash

	mu    sync.Mutex
	cache map[string]string
}

// Load detects and reads the package database. It never fails: a system it
// cannot read gets Kind "none" or "rpm (unreadable: ...)".
func Load(f *fsroot.FS) *DB {
	db := &DB{fs: f, files: map[string]entry{}, cache: map[string]string{}, Kind: "none"}
	if t, err := f.Readlink("/bin"); err == nil && strings.TrimPrefix(t, "/") == "usr/bin" {
		db.merged = true
	}
	switch {
	case f.Exists("/var/lib/dpkg/info"):
		db.Kind = "dpkg"
		db.newSum = md5.New
		db.loadDpkg()
	case f.Exists("/lib/apk/db/installed"):
		db.Kind = "apk"
		db.newSum = sha1.New
		db.loadApk()
	case f.Exists("/var/lib/pacman/local/ALPM_DB_VERSION"):
		db.Kind = "pacman"
		db.newSum = sha256.New
		db.loadPacman()
	case f.Exists("/var/lib/rpm"), f.Exists("/usr/lib/sysimage/rpm"):
		db.Kind = "rpm"
		db.newSum = md5.New
		if err := db.loadRpm(); err != nil {
			db.Kind = rpmKindError(err)
			db.files = map[string]entry{}
		}
	}
	return db
}

// Available reports whether ownership can be checked at all.
func (db *DB) Available() bool {
	return db.Kind == "dpkg" || db.Kind == "apk" || db.Kind == "pacman" || db.Kind == "rpm"
}

// Files returns how many paths the database knows.
func (db *DB) Files() int { return len(db.files) }

func (db *DB) loadDpkg() {
	hasSums := map[string]bool{}
	ents, _ := db.fs.ReadDir("/var/lib/dpkg/info")
	for _, e := range ents {
		name := e.Name
		switch {
		case strings.HasSuffix(name, ".list"):
			pkg := strings.TrimSuffix(name, ".list")
			db.eachLine(e.Path, func(l string) {
				if !strings.HasPrefix(l, "/") || l == "/." {
					return
				}
				p := path.Clean(l)
				en := db.files[p]
				en.pkg = pkg
				db.files[p] = en
			})
		case strings.HasSuffix(name, ".md5sums"):
			pkg := strings.TrimSuffix(name, ".md5sums")
			hasSums[pkg] = true
			db.eachLine(e.Path, func(l string) {
				sum, rel, ok := strings.Cut(l, "  ")
				if !ok || len(sum) != 32 {
					return
				}
				p := path.Clean("/" + rel)
				en := db.files[p]
				if en.pkg == "" {
					en.pkg = pkg
				}
				en.sum = sum
				db.files[p] = en
			})
		}
	}
	// Conffile checksums live in the status file, not in *.md5sums.
	pkg := ""
	inConf := false
	db.eachLine("/var/lib/dpkg/status", func(l string) {
		switch {
		case strings.HasPrefix(l, "Package: "):
			pkg = strings.TrimSpace(strings.TrimPrefix(l, "Package: "))
			inConf = false
		case strings.HasPrefix(l, "Conffiles:"):
			inConf = true
		case inConf && strings.HasPrefix(l, " /"):
			fs := strings.Fields(l)
			if len(fs) < 2 || len(fs[1]) != 32 {
				return
			}
			p := path.Clean(fs[0])
			en := db.files[p]
			if en.pkg == "" {
				en.pkg = pkg
			}
			en.sum = fs[1]
			en.conffile = true
			db.files[p] = en
		default:
			if !strings.HasPrefix(l, " ") {
				inConf = false
			}
		}
	})
	// dpkg records an md5 for every regular file a package ships except
	// its conffiles (above), so a listed path without one is a directory
	// or a symlink in the package.
	for p, en := range db.files {
		if en.sum == "" && !en.conffile && hasSums[en.pkg] {
			en.nonreg = true
			db.files[p] = en
		}
	}
}

func (db *DB) loadApk() {
	pkg, dir := "", ""
	var last string
	db.eachLine("/lib/apk/db/installed", func(l string) {
		if len(l) < 2 || l[1] != ':' {
			return
		}
		v := l[2:]
		switch l[0] {
		case 'P':
			pkg, dir, last = v, "", ""
		case 'F':
			dir = v
		case 'R':
			last = path.Clean("/" + path.Join(dir, v))
			db.files[last] = entry{pkg: pkg}
		case 'Z':
			if last == "" || !strings.HasPrefix(v, "Q1") {
				return
			}
			raw, err := base64.StdEncoding.DecodeString(v[2:])
			if err != nil {
				return
			}
			en := db.files[last]
			en.sum = hex.EncodeToString(raw)
			db.files[last] = en
		}
	})
}

// loadPacman reads /var/lib/pacman/local/<name>-<ver>-<rel>/{mtree,files}.
// mtree is gzip-compressed and carries a sha256 for every file; the
// %BACKUP% section of files lists configuration files admins may edit.
func (db *DB) loadPacman() {
	ents, _ := db.fs.ReadDir("/var/lib/pacman/local")
	for _, e := range ents {
		if !e.Info.IsDir() {
			continue
		}
		pkg := e.Name
		if parts := strings.Split(pkg, "-"); len(parts) > 2 {
			pkg = strings.Join(parts[:len(parts)-2], "-") // drop -<pkgver>-<pkgrel>
		}
		db.readMtree(e.Path+"/mtree", pkg)
		inBackup := false
		db.eachLine(e.Path+"/files", func(l string) {
			switch {
			case strings.HasPrefix(l, "%"):
				inBackup = l == "%BACKUP%"
			case inBackup && l != "":
				rel, _, _ := strings.Cut(l, "\t")
				p := path.Clean("/" + rel)
				if en, ok := db.files[p]; ok {
					en.conffile = true
					db.files[p] = en
				}
			}
		})
	}
}

func (db *DB) readMtree(p, pkg string) {
	fh, err := db.fs.Open(p)
	if err != nil {
		return
	}
	defer fh.Close()
	zr, err := gzip.NewReader(fh)
	if err != nil {
		return
	}
	defer zr.Close()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	defType := "file"
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		kv := map[string]string{}
		for _, a := range f[1:] {
			if k, v, ok := strings.Cut(a, "="); ok {
				kv[k] = v
			}
		}
		if f[0] == "/set" {
			if t, ok := kv["type"]; ok {
				defType = t
			}
			continue
		}
		if !strings.HasPrefix(f[0], "./") || strings.HasPrefix(f[0], "./.") && !strings.Contains(f[0][2:], "/") {
			continue // .PKGINFO, .BUILDINFO, .MTREE
		}
		t := defType
		if v, ok := kv["type"]; ok {
			t = v
		}
		fp := path.Clean("/" + unescapeOctal(f[0][2:]))
		if t != "file" {
			if _, ok := db.files[fp]; !ok {
				db.files[fp] = entry{pkg: pkg, nonreg: true}
			}
			continue
		}
		db.files[fp] = entry{pkg: pkg, sum: kv["sha256digest"]}
	}
}

// unescapeOctal decodes mtree's \ooo escapes (\040 for a space).
func unescapeOctal(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (db *DB) eachLine(p string, fn func(string)) {
	fh, err := db.fs.Open(p)
	if err != nil {
		return
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
}

// aliases returns the spellings a path may have in the database. On merged
// /usr systems /bin/x and /usr/bin/x are the same file but dpkg records
// whichever the package used.
func (db *DB) aliases(p string) []string {
	out := []string{p}
	if !db.merged {
		return out
	}
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/"} {
		if strings.HasPrefix(p, d) {
			return append(out, "/usr"+p)
		}
		if strings.HasPrefix(p, "/usr"+d) {
			return append(out, strings.TrimPrefix(p, "/usr"))
		}
	}
	return out
}

func (db *DB) lookup(p string) (entry, bool) {
	for _, a := range db.aliases(path.Clean(p)) {
		if e, ok := db.files[a]; ok {
			return e, true
		}
	}
	return entry{}, false
}

// Owner returns the owning package of p, or "".
func (db *DB) Owner(p string) string {
	e, _ := db.lookup(p)
	return e.pkg
}

// Verify fills in the package fields of fi. It looks the path up as given
// and, when that is a symlink, as resolved.
func (db *DB) Verify(fi *model.FileInfo, resolved string) {
	if !db.Available() || fi == nil || !fi.Exists {
		return
	}
	e, ok := db.lookup(fi.Path)
	if ok && e.nonreg {
		// A regular file where the package installed a symlink: the
		// classic way to replace a program on systems whose commands are
		// links to a multi-call binary (busybox, uutils).
		if st, err := db.fs.Lstat(fi.Path); err == nil && st.Mode().IsRegular() {
			fi.Package, fi.PkgStatus = e.pkg, model.PkgModified
			return
		}
	}
	if ok && db.Kind == "apk" && e.sum != "" && resolved != "" && resolved != fi.Path {
		// apk records a symlink's checksum as the sha1 of its target text.
		if t, err := db.fs.Readlink(fi.Path); err == nil {
			h := sha1.Sum([]byte(t))
			if !strings.EqualFold(hex.EncodeToString(h[:]), e.sum) {
				fi.Package, fi.PkgStatus = e.pkg, model.PkgModified
				return
			}
			if re, rok := db.lookup(resolved); rok {
				e = re
			} else {
				fi.Package, fi.PkgStatus = e.pkg, model.PkgVerified
				return
			}
		}
	}
	if (!ok || e.sum == "") && resolved != "" && resolved != fi.Path {
		// A packaged symlink (/bin/sh -> dash) has no checksum of its own;
		// verify the file it points at.
		if re, rok := db.lookup(resolved); rok {
			e, ok = re, true
		}
	}
	if !ok {
		fi.PkgStatus = model.PkgUnowned
		return
	}
	fi.Package = e.pkg
	if e.sum == "" {
		fi.PkgStatus = model.PkgOwned
		return
	}
	got := db.sum(resolved, e.algo)
	switch {
	case got == "":
		fi.PkgStatus = model.PkgOwned
	case strings.EqualFold(got, e.sum):
		fi.PkgStatus = model.PkgVerified
	case e.conffile:
		fi.PkgStatus = model.PkgConfEdited
	default:
		fi.PkgStatus = model.PkgModified
	}
}

func (db *DB) sum(p string, algo uint8) string {
	key := p + "\x00" + strconv.Itoa(int(algo))
	db.mu.Lock()
	if s, ok := db.cache[key]; ok {
		db.mu.Unlock()
		return s
	}
	db.mu.Unlock()
	fh, err := db.fs.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	newSum := db.newSum
	if f := rpmAlgos[uint32(algo)]; algo != 0 && f != nil {
		newSum = f
	}
	h := newSum()
	if _, err := io.Copy(h, fh); err != nil {
		return ""
	}
	s := hex.EncodeToString(h.Sum(nil))
	db.mu.Lock()
	db.cache[key] = s
	db.mu.Unlock()
	return s
}

// IsELF is a small helper used by several checks.
func IsELF(b []byte) bool { return bytes.HasPrefix(b, []byte("\x7fELF")) }
