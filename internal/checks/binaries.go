package checks

import (
	"io/fs"
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
	"github.com/ashvinctrl/yantra/internal/pkgdb"
)

var systemBinDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// Libraries loaded by sshd, login, sudo and most daemons. A modified copy
// is a backdoor in every one of them.
var coreLibs = []string{"libc.so.6", "libpam.so.0", "libcrypt.so.1", "libcrypt.so.2", "libselinux.so.1", "libaudit.so.1",
	"libsystemd.so.0", "libcrypto.so.3", "libssl.so.3", "libcrypto.so.1.1", "libssl.so.1.1", "libkeyutils.so.1",
	"liblzma.so.5", "libz.so.1", "libgcrypt.so.20", "libpam_misc.so.0", "libnsl.so.2", "libutil.so.1",
	"ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1", "ld-musl-x86_64.so.1", "ld-musl-aarch64.so.1"}

// Binaries verifies every program in the system bin directories and the
// core shared libraries against the package database: a replaced or
// wrapped system program runs the attacker's code every time anyone uses
// it. It also covers alternatives links and /usr/local programs that
// shadow system ones in the default PATH.
func Binaries(c *Context) []model.Finding {
	if !c.Pkg.Available() {
		c.Note("binaries: no supported package database, so system programs could not be verified")
		return nil
	}
	var out []model.Finding
	seen := map[string]bool{}
	sysNames := map[string]string{}
	check := func(p string, lib bool) {
		lst, err := c.FS.Lstat(p)
		if err != nil {
			return
		}
		// Regular files are de-duplicated by where they really are (/bin/x
		// and /usr/bin/x on merged-/usr systems), links by where the link
		// itself is: many links share one target.
		key, err := c.FS.Resolve(p)
		if lst.Mode()&fs.ModeSymlink != 0 {
			dir, derr := c.FS.Resolve(path.Dir(p))
			key, err = path.Join(dir, path.Base(p)), derr
		}
		if err != nil || seen[key] {
			return
		}
		seen[key] = true
		if lst.Mode()&fs.ModeSymlink != 0 {
			// On busybox and uutils systems commands are links to one
			// multi-call binary, so a moved-aside original is a link too.
			if base := path.Base(p); movedAside(base) != "" && c.Pkg.Owner(p) == "" {
				fi := c.File(p)
				f := model.Finding{Check: "binaries", Technique: "T1554", Path: p, Entry: base,
					Title: "system program link " + base, File: fi}
				f.Raise(model.Medium, "a link named like a moved-aside original ("+movedAside(base)+") that no package ships: the real program may have been replaced by a wrapper")
				out = append(out, f)
			}
			return
		}
		if !lst.Mode().IsRegular() {
			return
		}
		fi := c.File(p)
		switch fi.PkgStatus {
		case model.PkgVerified, model.PkgOwned, model.PkgConfEdited:
			return
		}
		what := "program"
		if lib {
			what = "core library"
		}
		f := model.Finding{Check: "binaries", Technique: "T1554", Path: p, Entry: path.Base(p),
			Title: "system " + what + " " + path.Base(p), File: fi}
		c.ScoreFile(&f, fi, true)
		if fi.PkgStatus == model.PkgModified {
			f.Raise(model.High, "a system "+what+" that differs from its package runs modified code every time it is used")
		}
		if fi.PkgStatus == model.PkgUnowned {
			data, _, _ := c.FS.ReadFile(p)
			kind := "script"
			if pkgdb.IsELF(data) {
				kind = "binary"
			}
			f.Raise(model.Low, kind+" in a system directory that no package ships")
			if suf := movedAside(path.Base(p)); suf != "" {
				f.Raise(model.Medium, "named like a moved-aside original ("+suf+"): the real program may have been replaced by a wrapper")
			}
		}
		if h := heur.HiddenComponent(p); h != "" {
			f.Raise(model.Medium, "hidden file name in a system directory ("+h+")")
		}
		c.ScanScript(&f, p)
		out = append(out, f)
	}
	for _, d := range systemBinDirs {
		ents, _ := c.FS.ReadDir(d)
		for _, e := range ents {
			sysNames[e.Name] = e.Path
			check(e.Path, false)
		}
	}
	for _, pat := range libDirs {
		for _, d := range c.globAll(pat) {
			for _, lib := range coreLibs {
				if p := path.Join(d, lib); c.FS.Exists(p) {
					check(p, true)
				}
			}
		}
	}

	// Alternatives: /etc/alternatives/<name> links to the program that
	// <name> (editor, pager, java...) means on this system.
	for _, e := range c.FS.Files("/etc/alternatives") {
		target, err := c.FS.Readlink(e.Path)
		if err != nil || !strings.HasPrefix(target, "/") {
			continue
		}
		fi := c.File(target)
		if !fi.Exists || fi.PkgStatus == model.PkgVerified || fi.PkgStatus == model.PkgOwned {
			continue
		}
		f := model.Finding{Check: "binaries", Technique: "T1574", Path: e.Path, Entry: e.Name + " -> " + target,
			Title: "alternative " + e.Name + " points to " + target, File: fi}
		c.ScoreFile(&f, fi, true)
		if fi.PkgStatus == model.PkgUnowned {
			f.Raise(model.Medium, "every use of "+e.Name+" runs "+target+", which no package ships")
		}
		c.ScanScript(&f, target)
		out = append(out, f)
	}

	// /usr/local/bin comes first in the default PATH, so a program there
	// with a system program's name runs instead of it.
	for _, d := range []string{"/usr/local/bin", "/usr/local/sbin"} {
		for _, e := range c.FS.Files(d) {
			sys, shadows := sysNames[e.Name]
			hidden := strings.HasPrefix(e.Name, ".")
			if !shadows && !hidden {
				continue
			}
			fi := c.File(e.Path)
			f := model.Finding{Check: "binaries", Technique: "T1574.007", Path: e.Path, Entry: e.Name, Title: e.Name + " in " + d, File: fi}
			c.ScoreFile(&f, fi, true)
			if shadows {
				f.Raise(model.Low, "runs instead of "+sys+" for everyone using the default PATH")
			}
			if hidden {
				f.Raise(model.Medium, "hidden program in "+d)
			}
			c.ScanScript(&f, e.Path)
			out = append(out, f)
		}
	}
	return Finish(out)
}

func movedAside(name string) string {
	for _, suf := range []string{".original", ".orig", ".real", ".bak", ".old", ".distrib"} {
		if strings.HasSuffix(name, suf) {
			return suf
		}
	}
	return ""
}
