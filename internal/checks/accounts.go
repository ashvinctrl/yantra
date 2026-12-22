package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// Accounts covers UID 0 and passwordless accounts and privileged group
// membership.
func Accounts(c *Context) []model.Finding {
	var out []model.Finding
	pw := c.File("/etc/passwd")
	names := map[string]int{}
	c.Lines("/etc/passwd", func(n int, l string) {
		f := strings.Split(l, ":")
		if len(f) < 7 || isComment(l) {
			return
		}
		names[f[0]]++
		fd := model.Finding{Check: "accounts", Technique: "T1136.001", Path: "/etc/passwd", Line: n,
			Entry: f[0] + ":" + f[2] + ":" + f[6], File: pw}
		switch {
		case f[2] == "0" && f[0] != "root":
			fd.Title = "second account with UID 0: " + f[0]
			fd.Raise(model.Critical, "UID 0 gives "+f[0]+" full root rights under another name")
		case f[1] == "":
			fd.Title = "account without a password field: " + f[0]
			fd.Raise(model.High, "empty password field in /etc/passwd lets anyone log in as "+f[0]+" where the service allows it")
		case f[1] != "x" && f[1] != "*" && !strings.HasPrefix(f[1], "!"):
			fd.Title = "password hash in /etc/passwd: " + f[0]
			fd.Raise(model.Medium, "a hash in the world-readable /etc/passwd overrides /etc/shadow and can be cracked offline")
		default:
			return
		}
		out = append(out, fd)
	})
	for n, cnt := range names {
		if cnt > 1 {
			fd := model.Finding{Check: "accounts", Technique: "T1136.001", Path: "/etc/passwd", Entry: "duplicate " + n,
				Title: "account name defined more than once: " + n, File: pw}
			fd.Raise(model.Medium, "duplicate entries can hide a second set of credentials for "+n)
			out = append(out, fd)
		}
	}

	shells := map[string]string{}
	for _, u := range c.Users {
		shells[u.Name] = u.Shell
	}
	if fh, err := c.FS.Open("/etc/shadow"); err != nil {
		c.Note("could not read /etc/shadow (%v); empty-password check skipped, run as root", trimErr(err))
	} else {
		fh.Close()
		sh := c.File("/etc/shadow")
		c.Lines("/etc/shadow", func(n int, l string) {
			f := strings.Split(l, ":")
			if len(f) < 2 || f[1] != "" {
				return
			}
			s := shells[f[0]]
			if strings.HasSuffix(s, "nologin") || strings.HasSuffix(s, "/false") || s == "" {
				return
			}
			fd := model.Finding{Check: "accounts", Technique: "T1136.001", Path: "/etc/shadow", Line: n,
				Entry: f[0] + " empty", Title: "login account with an empty password: " + f[0], File: sh}
			fd.Raise(model.High, f[0]+" has a login shell and no password")
			out = append(out, fd)
		})
	}

	// System accounts (below UID_MIN) normally cannot log in. One with a
	// real shell and a usable password, or with SSH keys, is a login nobody
	// watches.
	uidMin := 1000
	c.Lines("/etc/login.defs", func(_ int, l string) {
		if fs := strings.Fields(l); len(fs) == 2 && fs[0] == "UID_MIN" {
			fmt.Sscanf(fs[1], "%d", &uidMin)
		}
	})
	usable := map[string]bool{}
	c.Lines("/etc/shadow", func(_ int, l string) {
		f := strings.Split(l, ":")
		if len(f) > 1 && strings.HasPrefix(f[1], "$") {
			usable[f[0]] = true
		}
	})
	for _, u := range c.Users {
		if u.UID == 0 || u.UID >= uidMin && u.UID != 65534 || !loginShell(u.Shell) {
			continue
		}
		fd := model.Finding{Check: "accounts", Technique: "T1078.003", Path: "/etc/passwd", Entry: u.Name + " shell " + u.Shell,
			Title: "system account with a login shell: " + u.Name, File: pw}
		if usable[u.Name] {
			fd.Raise(model.High, u.Name+" is a system account (uid "+fmt.Sprint(u.UID)+") with a login shell and a usable password")
		} else {
			fd.Raise(model.Low, u.Name+" is a system account (uid "+fmt.Sprint(u.UID)+") with a login shell; key-based or su logins work without a password")
		}
		out = append(out, fd)
	}

	grp := c.File("/etc/group")
	privileged := map[string]string{
		"root": "root group", "sudo": "may use sudo", "wheel": "may use sudo/su", "admin": "may use sudo",
		"docker": "docker access is root-equivalent", "lxd": "lxd access is root-equivalent",
		"disk": "raw disk access is root-equivalent", "shadow": "can read password hashes",
	}
	c.Lines("/etc/group", func(n int, l string) {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			return
		}
		why, ok := privileged[f[0]]
		if !ok || f[3] == "" {
			return
		}
		for _, m := range strings.Split(f[3], ",") {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			fd := model.Finding{Check: "accounts", Technique: "T1098", Path: "/etc/group", Line: n,
				Entry: f[0] + ":" + m, Title: fmt.Sprintf("%s is in group %s (%s)", m, f[0], why), File: grp}
			out = append(out, fd)
		}
	})

	// One inventory entry per account database. The entry text never
	// changes, so a baseline diff reports any edit to the file (a new
	// account, a changed password hash) as a change to this entry.
	for _, db := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"} {
		if fi := c.File(db); fi.Exists {
			out = append(out, model.Finding{Check: "accounts", Technique: "T1098", Path: db, Entry: "account database",
				Title: "account database " + db, File: fi})
		}
	}
	return Finish(out)
}

// Sudo covers sudo rules and defaults, following includes the way sudo does.
func Sudo(c *Context) []model.Finding { return Finish(append(c.sudoers(), c.sudoPlugins()...)) }

// sudoPlugins covers Plugin lines in /etc/sudo.conf: sudo loads each plugin
// into every sudo run, as root, where it sees the command line and any
// password typed.
func (c *Context) sudoPlugins() []model.Finding {
	var out []model.Finding
	conf := "/etc/sudo.conf"
	fi := c.File(conf)
	if !fi.Exists {
		return nil
	}
	c.Lines(conf, func(n int, l string) {
		fs := strings.Fields(l)
		if len(fs) < 3 || fs[0] != "Plugin" {
			return
		}
		lib := fs[2]
		var lf *model.FileInfo
		if strings.HasPrefix(lib, "/") {
			lf = c.File(lib)
		} else {
			for _, d := range []string{"/usr/libexec/sudo", "/usr/lib/sudo", "/usr/local/libexec/sudo", "/usr/lib64/sudo"} {
				if t := c.File(path.Join(d, lib)); t.Exists {
					lf = t
					break
				}
			}
			if lf == nil {
				lf = c.File(path.Join("/usr/libexec/sudo", lib))
			}
		}
		f := model.Finding{Check: "sudo", Technique: "T1548.003", Path: conf, Line: n, Entry: strings.Join(fs[1:], " "),
			Title: "sudo plugin " + fs[1] + " (" + path.Base(lf.Path) + ")", File: fi, Targets: []*model.FileInfo{lf}}
		c.ScoreFile(&f, lf, true)
		switch {
		case !lf.Exists:
			f.Reasons = append(f.Reasons, lf.Path+" does not exist")
		case lf.PkgStatus == model.PkgUnowned:
			f.Raise(model.High, lf.Path+" runs inside every sudo call as root and sees typed passwords; no package ships it")
		}
		out = append(out, f)
	})
	return out
}

func trimErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		return s[i+2:]
	}
	return s
}

var sudoAlias = regexp.MustCompile(`^(User|Runas|Host|Cmnd|Cmd)_Alias\b`)

func (c *Context) sudoers() []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	var read func(p string, depth int)
	readDir := func(dir string, depth int) {
		for _, e := range c.FS.Files(dir) {
			// sudo skips names ending in ~ or containing a dot.
			if strings.HasSuffix(e.Name, "~") || strings.Contains(e.Name, ".") {
				if e.Name != "README" {
					fd := model.Finding{Check: "sudo", Technique: "T1548.003", Path: e.Path, Entry: "ignored " + e.Name,
						Title: "file in " + dir + " that sudo ignores"}
					fd.Reasons = []string{"sudo skips files whose name contains a dot or ends in ~, so these rules are not active"}
					out = append(out, fd)
				}
				continue
			}
			read(e.Path, depth+1)
		}
	}
	read = func(p string, depth int) {
		if depth > 8 || seen[p] {
			return
		}
		seen[p] = true
		if fh, err := c.FS.Open(p); err != nil {
			if c.FS.Exists(p) || !errors.Is(err, fs.ErrNotExist) {
				c.Note("could not read %s (%s); sudo rules not checked, run as root", p, trimErr(err))
			}
			return
		} else {
			fh.Close()
		}
		fi := c.File(p)
		if fi.Mode != "" && parseMode(fi.Mode)&0o022 != 0 {
			fd := model.Finding{Check: "sudo", Technique: "T1548.003", Path: p, Entry: "mode " + fi.Mode,
				Title: "sudoers file writable by non-root", File: fi}
			fd.Raise(model.Medium, "sudo refuses group- or world-writable sudoers files, but the permissions show tampering")
			out = append(out, fd)
		}
		c.LogicalLines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			for _, d := range []string{"#includedir", "@includedir"} {
				if strings.HasPrefix(t, d+" ") {
					readDir(resolveInclude(p, strings.TrimSpace(t[len(d):])), depth)
					return
				}
			}
			for _, d := range []string{"#include", "@include"} {
				if strings.HasPrefix(t, d+" ") {
					read(resolveInclude(p, strings.TrimSpace(t[len(d):])), depth+1)
					return
				}
			}
			if isComment(t) || sudoAlias.MatchString(t) {
				return
			}
			fd := model.Finding{Check: "sudo", Technique: "T1548.003", Path: p, Line: n, Entry: t, File: fi}
			if strings.HasPrefix(t, "Defaults") {
				fd.Title = "sudo default: " + t
				lower := strings.ToLower(t)
				switch {
				case regexp.MustCompile(`env_keep\s*\+?=.*\b(ld_preload|ld_library_path|ld_audit)\b`).MatchString(lower):
					fd.Raise(model.High, "keeps a dynamic-linker variable across sudo, which lets any sudo user inject code as root")
				case strings.Contains(lower, "!env_reset"):
					fd.Raise(model.Medium, "env_reset is off, so the caller's environment reaches commands run as root")
				case strings.Contains(lower, "secure_path") && (strings.Contains(lower, "/tmp") || strings.Contains(lower, "/home/")):
					fd.Raise(model.High, "secure_path includes a user-writable directory")
				default:
					return // ordinary defaults are not worth a line each
				}
				out = append(out, fd)
				return
			}
			who := strings.Fields(t)[0]
			fd.Title = "sudo rule for " + who
			if strings.Contains(t, "NOPASSWD") {
				if regexp.MustCompile(`NOPASSWD\s*:\s*ALL\s*$`).MatchString(t) {
					if path.Base(p) == "90-cloud-init-users" {
						fd.Raise(model.Low, "passwordless sudo for everything (written by cloud-init on cloud images)")
					} else {
						fd.Raise(model.Medium, "passwordless sudo for every command")
					}
				} else {
					fd.Raise(model.Low, "passwordless sudo for specific commands")
				}
			}
			if _, cmds, ok := strings.Cut(t, "="); ok {
				c.Command(&fd, cmds, true)
			}
			out = append(out, fd)
		})
	}
	read("/etc/sudoers", 0)
	return out
}

func resolveInclude(from, p string) string {
	p = strings.Trim(p, `"`)
	if strings.HasPrefix(p, "/") {
		return p
	}
	return path.Join(path.Dir(from), p)
}

func loginShell(s string) bool {
	switch path.Base(s) {
	case "", "nologin", "false", "sync", "shutdown", "halt", "git-shell", "true":
		return false
	}
	return true
}
