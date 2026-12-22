package checks

import (
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

// Linker covers /etc/ld.so.preload (a library injected into every dynamic
// program, the classic userland rootkit hook) and the library search path.
func Linker(c *Context) []model.Finding {
	var out []model.Finding
	pre := "/etc/ld.so.preload"
	if c.FS.Exists(pre) {
		fi := c.File(pre)
		c.Lines(pre, func(n int, l string) {
			if isComment(l) {
				return
			}
			for _, lib := range strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' }) {
				f := model.Finding{Check: "linker", Technique: "T1574.006", Path: pre, Line: n, Entry: lib,
					Title: "library preloaded into every program: " + lib, File: fi}
				f.Raise(model.High, "ld.so.preload injects "+lib+" into every dynamically linked process, including sshd and login")
				lf := c.File(lib)
				f.Targets = append(f.Targets, lf)
				if !lf.Exists {
					f.Reasons = append(f.Reasons, lib+" does not exist (the loader prints an error on every command)")
				} else {
					c.ScoreFile(&f, lf, true)
					if lf.PkgStatus == model.PkgUnowned {
						f.Raise(model.Critical, lib+" is not shipped by any package")
					}
				}
				out = append(out, f)
			}
		})
	}

	seen := map[string]bool{}
	var read func(p string, depth int)
	read = func(p string, depth int) {
		if depth > 8 || seen[p] {
			return
		}
		seen[p] = true
		fi := c.File(p)
		c.Lines(p, func(n int, l string) {
			if isComment(l) {
				return
			}
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "include ") {
				pat := strings.TrimSpace(strings.TrimPrefix(t, "include "))
				if !strings.HasPrefix(pat, "/") {
					pat = path.Join(path.Dir(p), pat)
				}
				for _, m := range c.glob(pat) {
					read(m, depth+1)
				}
				return
			}
			dir := path.Clean(strings.Fields(t)[0])
			f := model.Finding{Check: "linker", Technique: "T1574.006", Path: p, Line: n, Entry: dir,
				Title: "library search directory " + dir, File: fi}
			if heur.InTempDir(dir + "/") {
				f.Raise(model.High, "libraries are loaded from a world-writable temp directory")
			}
			if strings.HasPrefix(dir, "/home/") || strings.HasPrefix(dir, "/root") {
				f.Raise(model.High, "libraries are loaded from a home directory")
			}
			if m, err := c.FS.MetaOf(dir); err == nil && m.Mode.Perm()&0o002 != 0 {
				f.Raise(model.High, dir+" is world-writable, so anyone can plant a library every program loads")
			}
			if fi.PkgStatus == model.PkgVerified && f.Severity == model.Info {
				return
			}
			out = append(out, f)
		})
	}
	read("/etc/ld.so.conf", 0)
	out = append(out, c.hwcaps()...)
	return Finish(out)
}

// hwcaps covers glibc-hwcaps subdirectories. The loader searches
// <libdir>/glibc-hwcaps/<level>/ before <libdir> itself on CPUs that support
// the level, so a library placed there replaces the real one for every
// program, with no ld.so.preload entry and no environment variable.
func (c *Context) hwcaps() []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, pat := range []string{"/lib/glibc-hwcaps/*", "/usr/lib/glibc-hwcaps/*", "/lib64/glibc-hwcaps/*", "/usr/lib64/glibc-hwcaps/*",
		"/lib/*-linux-gnu*/glibc-hwcaps/*", "/usr/lib/*-linux-gnu*/glibc-hwcaps/*", "/usr/local/lib/glibc-hwcaps/*"} {
		for _, dir := range c.globAll(pat) {
			for _, e := range c.FS.Files(dir) {
				r, err := c.FS.Resolve(e.Path)
				if err != nil || seen[r] {
					continue
				}
				seen[r] = true
				fi := c.File(e.Path)
				if fi.PkgStatus == model.PkgVerified {
					continue
				}
				f := model.Finding{Check: "linker", Technique: "T1574.006", Path: e.Path, Entry: e.Name,
					Title: "library in a glibc-hwcaps directory: " + e.Name, File: fi}
				c.ScoreFile(&f, fi, true)
				if fi.PkgStatus == model.PkgUnowned {
					f.Raise(model.High, "loaded instead of "+path.Join(path.Dir(path.Dir(dir)), e.Name)+" by every program on CPUs that support "+path.Base(dir)+"; no package ships it")
				}
				out = append(out, f)
			}
		}
	}
	return out
}
