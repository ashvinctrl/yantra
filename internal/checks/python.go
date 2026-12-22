package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

var pythonSiteDirs = []string{
	"/usr/lib/python3/dist-packages", "/usr/lib/python3*/site-packages", "/usr/lib/python3*/dist-packages",
	"/usr/local/lib/python3*/dist-packages", "/usr/local/lib/python3*/site-packages",
	"/usr/lib64/python3*/site-packages", "/usr/lib/python2*/dist-packages", "/usr/lib/python2*/site-packages",
	"/usr/lib/python3*", "/etc/python3*",
}

var (
	pyDanger = regexp.MustCompile(`\b(os\.system|os\.popen|os\.exec\w*|subprocess|pty\.spawn|socket|urlopen|urllib|requests\.|http\.client|b64decode|base64|codecs\.decode|marshal\.loads|zlib\.decompress|exec\s*\(|eval\s*\(|compile\s*\()`)
	// Lines that installers write and that only adjust import machinery.
	pthBenign = []*regexp.Regexp{
		regexp.MustCompile(`^import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os\.environ\.get\(var, '(local|stdlib)'\) == 'local'; enabled and __import__\('_distutils_hack'\)\.add_shim\(\); ?$`),
		regexp.MustCompile(`^import _virtualenv\s*$`),
		regexp.MustCompile(`^import __editable___[\w.]+_finder; __editable___[\w.]+_finder\.install\([^)]*\)\s*$`),
		regexp.MustCompile(`^import sys, types, os;has_mfs = sys\.version_info > \(3, 5\);p = os\.path\.join\(`),
		regexp.MustCompile(`^import _virtualenv_embedded\s*$`),
	}
)

// Python covers .pth files (every "import" line in one runs at the start of
// every Python process using that site directory) and sitecustomize /
// usercustomize modules, which run at the same point.
func Python(c *Context) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	scanDir := func(dir, who string, root bool) {
		r, err := c.FS.Resolve(dir)
		if err != nil || seen[r] {
			return
		}
		seen[r] = true
		for _, e := range c.FS.Files(dir) {
			if r, err := c.FS.Resolve(e.Path); err != nil || seen[r] {
				continue
			} else {
				seen[r] = true
			}
			switch {
			case strings.HasSuffix(e.Name, ".pth"):
				if f, ok := c.pthFile(e.Path, who, root); ok {
					out = append(out, f)
				}
			case e.Name == "sitecustomize.py" || e.Name == "usercustomize.py":
				fi := c.File(e.Path)
				f := model.Finding{Check: "python", Technique: "T1546", Path: e.Path, Entry: e.Name,
					Title: e.Name + " runs at every Python start (" + who + ")", File: fi}
				c.ScoreFile(&f, fi, root)
				if fi.PkgStatus == model.PkgVerified {
					out = append(out, f)
					continue
				}
				if fi.PkgStatus == model.PkgUnowned {
					f.Raise(model.Low, "not shipped by any package")
				}
				data, _, _ := c.FS.ReadFile(e.Path)
				c.scorePython(&f, string(data))
				out = append(out, f)
			}
		}
	}
	for _, pat := range pythonSiteDirs {
		for _, d := range c.globAll(pat) {
			if st, err := c.FS.Stat(d); err == nil && st.IsDir() {
				scanDir(d, "all users", true)
			}
		}
	}
	for _, u := range c.Homes() {
		for _, d := range c.globAll(path.Join(u.Home, ".local/lib/python*/site-packages")) {
			scanDir(d, u.Name, u.UID == 0)
		}
	}
	return Finish(out)
}

func (c *Context) pthFile(p, who string, root bool) (model.Finding, bool) {
	var code []string
	c.Lines(p, func(_ int, l string) {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "import ") || strings.HasPrefix(t, "import\t") {
			code = append(code, t)
		}
	})
	if len(code) == 0 {
		return model.Finding{}, false // path entries only
	}
	fi := c.File(p)
	f := model.Finding{Check: "python", Technique: "T1546", Path: p, Entry: clip(strings.Join(code, "\n"), 400),
		Title: path.Base(p) + " runs code at every Python start (" + who + ")", File: fi}
	c.ScoreFile(&f, fi, root)
	if fi.PkgStatus == model.PkgVerified {
		return f, true
	}
	benign := true
	for _, l := range code {
		ok := false
		for _, re := range pthBenign {
			ok = ok || re.MatchString(l)
		}
		benign = benign && ok
	}
	if !benign {
		f.Raise(model.Low, "a .pth import line runs in every Python process; this one is not a known installer shim")
	}
	c.scorePython(&f, strings.Join(code, "\n"))
	return f, true
}

func (c *Context) scorePython(f *model.Finding, code string) {
	if m := pyDanger.FindString(code); m != "" {
		f.Raise(model.High, "Python startup code calls "+m+" (runs programs, opens connections or decodes a payload)")
	}
	for _, h := range heur.Text(code) {
		f.Raise(h.Severity, h.Reason)
	}
}
