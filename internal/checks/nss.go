package checks

import (
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

var libDirs = []string{"/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib/*-linux-gnu*", "/usr/lib/*-linux-gnu*", "/usr/local/lib"}

// NSS covers name service modules. Every program that looks up a user,
// group or host loads libnss_<service>.so.2 for each service named in
// /etc/nsswitch.conf, so a planted module runs inside sshd, login, sudo and
// cron, as root.
func NSS(c *Context) []model.Finding {
	var out []model.Finding
	conf := "/etc/nsswitch.conf"
	cfi := c.File(conf)
	if !cfi.Exists {
		return nil
	}
	type use struct {
		dbs  []string
		line int
	}
	services := map[string]*use{}
	var order []string
	c.Lines(conf, func(n int, l string) {
		if isComment(l) {
			return
		}
		db, rest, ok := strings.Cut(l, ":")
		if !ok {
			return
		}
		for _, w := range strings.Fields(stripBrackets(rest)) {
			if services[w] == nil {
				services[w] = &use{line: n}
				order = append(order, w)
			}
			services[w].dbs = append(services[w].dbs, strings.TrimSpace(db))
		}
	})
	var dirs []string
	for _, pat := range libDirs {
		dirs = append(dirs, c.globAll(pat)...)
	}
	for _, s := range order {
		u := services[s]
		f := model.Finding{Check: "nss", Technique: "T1556", Path: conf, Line: u.line, Entry: s,
			Title: "name service module " + s + " (" + strings.Join(u.dbs, ", ") + ")", File: cfi}
		var found *model.FileInfo
		seen := map[string]bool{}
		for _, d := range dirs {
			p := path.Join(d, "libnss_"+s+".so.2")
			r, err := c.FS.Resolve(p)
			if err != nil || seen[r] || !c.FS.Exists(p) {
				continue
			}
			seen[r] = true
			fi := c.File(p)
			f.Targets = append(f.Targets, fi)
			if found == nil {
				found = fi
			}
			c.ScoreFile(&f, fi, true)
			if fi.PkgStatus == model.PkgUnowned {
				f.Raise(model.High, p+" is loaded into every program that resolves "+strings.Join(u.dbs, "/")+" (sshd, login, sudo, cron) and no package ships it")
			}
		}
		if found == nil {
			f.Reasons = append(f.Reasons, "no libnss_"+s+".so.2 found in the library directories (built in, or lookups skip it)")
		}
		out = append(out, f)
	}
	return Finish(out)
}

func stripBrackets(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '[':
			depth++
		case r == ']' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}
