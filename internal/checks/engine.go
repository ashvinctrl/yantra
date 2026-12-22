package checks

import (
	"fmt"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

// Most persistence locations come in two shapes: a directory whose files
// something runs (hook directories), and a configuration file in which some
// directives name a command. The two table-driven scanners here cover the
// long tail of both; checks with real parsing needs have their own code.

// hookSpec is a directory (or single file) whose contents a program runs or
// sources.
type hookSpec struct {
	tech     string
	title    string
	paths    []string       // directories, or files when file is set; wildcards allowed
	file     bool           // paths name files, not directories
	suffix   string         // only names ending in this run ("" = all)
	execOnly bool           // run-parts semantics: files without an exec bit are ignored
	recurse  bool           // one level of subdirectories (dracut modules, initramfs scripts)
	user     bool           // runs as the logged-in user, not root
	dotfiles bool           // dot-files are expected here (/etc/skel)
	unowned  model.Severity // floor for files no package ships
}

// ignoredName reports names that run-parts style runners skip and package
// managers leave behind.
func ignoredName(n string) bool {
	if n == "README" || strings.HasPrefix(n, "README.") || strings.HasSuffix(n, "~") {
		return true
	}
	for _, s := range []string{".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-tmp", ".ucf-old", ".ucf-dist",
		".rpmsave", ".rpmnew", ".rpmorig", ".pacnew", ".pacsave", ".apk-new", ".disabled", ".bak"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// vendorPath reports whether p is under a directory only packages should
// write to. Files there that no package ships are more suspicious than the
// same files under /etc, and package-verified files there are not listed
// one by one (they are part of the package, not of the host's setup).
func vendorPath(p string) bool {
	return strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/usr/local/") || strings.HasPrefix(p, "/lib")
}

func (c *Context) hooks(check string, specs []hookSpec) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, s := range specs {
		var files []string
		for _, pat := range s.paths {
			for _, p := range c.globAll(pat) {
				st, err := c.FS.Stat(p)
				if err != nil {
					continue
				}
				switch {
				case s.file && !st.IsDir():
					files = append(files, p)
				case !s.file && st.IsDir():
					for _, e := range c.FS.Files(p) {
						files = append(files, e.Path)
					}
					if s.recurse {
						ents, _ := c.FS.ReadDir(p)
						for _, e := range ents {
							if st, err := c.FS.Stat(e.Path); err == nil && st.IsDir() {
								for _, e2 := range c.FS.Files(e.Path) {
									files = append(files, e2.Path)
								}
							}
						}
					}
				}
			}
		}
		for _, p := range files {
			name := path.Base(p)
			if ignoredName(name) || (s.suffix != "" && !strings.HasSuffix(name, s.suffix)) {
				continue
			}
			r, err := c.FS.Resolve(p)
			if err != nil || seen[r] {
				continue
			}
			seen[r] = true
			st, err := c.FS.Stat(p)
			// Windows (where the tests also run) reports no exec bits.
			if err != nil || s.execOnly && runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
				continue
			}
			fi := c.File(p)
			if fi.PkgStatus == model.PkgVerified && vendorPath(p) {
				continue
			}
			f := model.Finding{Check: check, Technique: s.tech, Path: p, Entry: name, Title: s.title + ": " + name, File: fi}
			c.ScoreFile(&f, fi, !s.user)
			if fi.PkgStatus == model.PkgUnowned && s.unowned > model.Info {
				why := "not shipped by any package"
				if vendorPath(p) {
					why = "in a vendor directory but not shipped by any package"
				}
				f.Raise(s.unowned, why)
			}
			if h := heur.HiddenComponent(p); h != "" && !s.dotfiles {
				f.Raise(model.Medium, "hidden file name ("+h+")")
			}
			if fi.PkgStatus != model.PkgVerified {
				c.CommandLines(&f, p, !s.user)
			}
			out = append(out, f)
		}
	}
	return out
}

// directive is one kind of line in a configuration file that names a
// command. The command is the regexp's "cmd" group, or the whole match.
type directive struct {
	re    *regexp.Regexp
	title string
	sev   model.Severity // floor; lowered one step when the program is a verified package file
	why   string
	noCmd bool // the match is not a command line
}

func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(s) }

func d(expr, title string, sev model.Severity, why string) directive {
	return directive{re: regexp.MustCompile(expr), title: title, sev: sev, why: why}
}

// configSpec is a set of configuration files and the directives in them
// that run something.
type configSpec struct {
	tech      string
	files     []string // system files, wildcards allowed
	userFiles []string // relative to each home directory
	user      bool     // system files are used by ordinary users, not root
	comments  string   // characters that start a comment line; default "#"
	rules     []directive
}

func (c *Context) configs(check string, specs []configSpec) []model.Finding {
	var out []model.Finding
	for _, s := range specs {
		seen := map[string]bool{}
		scan := func(p, who string, root bool) {
			r, err := c.FS.Resolve(p)
			if err != nil || seen[r] {
				return
			}
			seen[r] = true
			st, err := c.FS.Stat(p)
			if err != nil || st.IsDir() {
				return
			}
			fi := c.File(p)
			if fi.PkgStatus == model.PkgVerified {
				return
			}
			comments := s.comments
			if comments == "" {
				comments = "#"
			}
			c.LogicalLines(p, func(n int, l string) {
				t := strings.TrimSpace(l)
				if t == "" || strings.ContainsRune(comments, rune(t[0])) {
					return
				}
				for _, ru := range s.rules {
					m := ru.re.FindStringSubmatch(t)
					if m == nil {
						continue
					}
					cmd := m[0]
					if i := ru.re.SubexpIndex("cmd"); i > 0 {
						cmd = strings.TrimSpace(m[i])
					}
					f := model.Finding{Check: check, Technique: s.tech, Path: p, Line: n, Entry: clip(t, 400),
						Title: ru.title + " (" + who + ")", File: fi}
					c.ScoreFile(&f, fi, root)
					sev := ru.sev
					if !ru.noCmd && sev > model.Info && c.trustedProgram(cmd) {
						sev--
					}
					if sev > model.Info {
						f.Raise(sev, ru.why)
					} else if ru.why != "" {
						f.Reasons = append(f.Reasons, ru.why)
					}
					if ru.noCmd {
						for _, h := range heur.Text(cmd) {
							f.Raise(h.Severity, h.Reason)
						}
					} else {
						c.Command(&f, cmd, root)
					}
					out = append(out, f)
					break
				}
			})
		}
		for _, pat := range s.files {
			for _, p := range c.globAll(pat) {
				scan(p, "all users", !s.user)
			}
		}
		for _, u := range c.Homes() {
			for _, rel := range s.userFiles {
				for _, p := range c.globAll(path.Join(u.Home, rel)) {
					scan(p, u.Name, u.UID == 0)
				}
			}
		}
	}
	return out
}

// trustedProgram reports whether a command runs a package-verified program
// and, if it hands a script to an interpreter, a package-verified script.
func (c *Context) trustedProgram(cmd string) bool {
	first := heur.FirstWord(cmd)
	if first == "" || !strings.HasPrefix(first, "/") || heur.InlineCode(cmd) {
		return false
	}
	if !c.Pkg.Available() {
		// Without a package database, fall back to where the program lives:
		// a system program directory, not a temp or hidden path.
		return isSystemBinDir(first) || strings.HasPrefix(first, "/usr/lib/systemd/") || strings.HasPrefix(first, "/lib/systemd/") ||
			strings.HasPrefix(first, "/usr/libexec/") && heur.HiddenComponent(first) == ""
	}
	if c.File(first).PkgStatus != model.PkgVerified {
		return false
	}
	if s := heur.ScriptArg(cmd); s != "" && s != first {
		return c.File(s).PkgStatus == model.PkgVerified
	}
	return true
}

// globAll expands a pattern with wildcards in any path component, such as
// /usr/lib/python3*/site-packages/*.pth. Results are sorted.
func (c *Context) globAll(pat string) []string {
	pat = path.Clean("/" + pat)
	if !strings.ContainsAny(pat, "*?[") {
		if _, err := c.FS.Lstat(pat); err == nil {
			return []string{pat}
		}
		return nil
	}
	cur := []string{"/"}
	parts := strings.Split(strings.TrimPrefix(pat, "/"), "/")
	for i, part := range parts {
		last := i == len(parts)-1
		var next []string
		for _, dir := range cur {
			if !strings.ContainsAny(part, "*?[") {
				q := path.Join(dir, part)
				if _, err := c.FS.Lstat(q); err == nil {
					next = append(next, q)
				}
				continue
			}
			ents, _ := c.FS.ReadDir(dir)
			for _, e := range ents {
				if ok, _ := path.Match(part, e.Name); !ok {
					continue
				}
				if !last {
					if st, err := c.FS.Stat(e.Path); err != nil || !st.IsDir() {
						continue
					}
				}
				next = append(next, e.Path)
			}
		}
		cur = next
		if len(cur) == 0 {
			return nil
		}
	}
	sort.Strings(cur)
	return cur
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("... (%d bytes)", len(s))
}
