package checks

import (
	"fmt"
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

var pamModuleDirs = []string{
	"/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security",
	"/lib/aarch64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
	"/lib/i386-linux-gnu/security", "/usr/lib/i386-linux-gnu/security",
	"/lib64/security", "/usr/lib64/security", "/lib/security", "/usr/lib/security",
}

// PAM covers every module the PAM stacks load and every program pam_exec
// runs. A modified pam_unix.so or an extra module in common-auth sees every
// password typed on the host.
func PAM(c *Context) []model.Finding {
	var out []model.Finding
	files := []string{}
	if c.FS.Exists("/etc/pam.conf") {
		files = append(files, "/etc/pam.conf")
	}
	for _, e := range c.FS.Files("/etc/pam.d") {
		files = append(files, e.Path)
	}
	for _, p := range files {
		fi := c.File(p)
		isConf := p == "/etc/pam.conf"
		c.LogicalLines(p, func(n int, l string) {
			if isComment(l) {
				return
			}
			fields := pamFields(strings.TrimSpace(l))
			if isConf && len(fields) > 0 {
				fields = fields[1:] // pam.conf has a leading service name
			}
			if len(fields) < 3 || strings.HasPrefix(fields[0], "@") {
				return
			}
			typ := strings.TrimPrefix(fields[0], "-")
			control, module, args := fields[1], fields[2], fields[3:]
			if control == "include" || control == "substack" {
				return // names another file in /etc/pam.d, scanned on its own
			}
			modPath := module
			if !strings.HasPrefix(module, "/") {
				modPath = ""
				for _, d := range pamModuleDirs {
					if c.FS.Exists(path.Join(d, module)) {
						modPath = path.Join(d, module)
						break
					}
				}
			}
			f := model.Finding{Check: "pam", Technique: "T1556.003", Path: p, Line: n,
				Entry: strings.Join(fields, " "), Title: fmt.Sprintf("PAM %s module %s", typ, path.Base(module)), File: fi}
			sensitive := typ == "auth" || typ == "password"
			if strings.HasPrefix(module, "/") && !inPamDir(module) {
				f.Raise(model.High, "module loaded from an absolute path outside the PAM module directories")
			}
			if modPath == "" || !c.FS.Exists(modPath) {
				if !strings.HasPrefix(fields[0], "-") {
					f.Reasons = append(f.Reasons, "module file not found (PAM logs an error and treats the line as failed)")
				}
			} else {
				mfi := c.File(modPath)
				f.Targets = append(f.Targets, mfi)
				c.ScoreFile(&f, mfi, true)
				if mfi.PkgStatus == model.PkgUnowned {
					if sensitive {
						f.Raise(model.High, path.Base(modPath)+" is not shipped by any package and sees passwords in the "+typ+" stack")
					} else {
						f.Raise(model.Medium, path.Base(modPath)+" is not shipped by any package")
					}
				}
			}
			switch base := path.Base(module); {
			case fi.PkgStatus == model.PkgVerified:
				// the stack is exactly as its package shipped it
			case base == "pam_exec.so":
				f.Raise(model.Medium, "pam_exec runs a program on every "+typ+" event")
				for _, a := range args {
					if a == "expose_authtok" {
						f.Raise(model.High, "pam_exec expose_authtok hands the typed password to the program")
					}
				}
				c.Command(&f, strings.Join(args, " "), true)
			case base == "pam_permit.so":
				if typ == "auth" && (control == "sufficient" || strings.Contains(control, "success=done")) {
					f.Raise(model.Critical, "pam_permit as a sufficient auth module accepts any password")
				}
			}
			if !c.Pkg.Available() || fi.PkgStatus != model.PkgVerified || f.Severity > model.Info {
				out = append(out, f)
			}
		})
	}
	return Finish(out)
}

func inPamDir(p string) bool {
	for _, d := range pamModuleDirs {
		if path.Dir(p) == d {
			return true
		}
	}
	return false
}

// pamFields splits a PAM line, keeping [ ... ] control blocks together.
func pamFields(l string) []string {
	var out []string
	var b strings.Builder
	depth := 0
	for _, r := range l {
		switch {
		case r == '[':
			depth++
			b.WriteRune(r)
		case r == ']':
			depth--
			b.WriteRune(r)
		case (r == ' ' || r == '\t') && depth == 0:
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}
