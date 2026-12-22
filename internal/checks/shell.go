package checks

import (
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

var systemShellFiles = []string{
	"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/bash.bash_logout",
	"/etc/zsh/zshenv", "/etc/zsh/zprofile", "/etc/zsh/zshrc", "/etc/zsh/zlogin", "/etc/zsh/zlogout",
	"/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/zlogin",
	"/etc/csh.cshrc", "/etc/csh.login", "/etc/fish/config.fish",
	"/etc/environment", "/etc/security/pam_env.conf",
}

// Login shells source only *.sh from profile.d (and fish only *.fish), so
// README or foo.sh.disabled there never run.
var systemShellDirs = map[string]string{"/etc/profile.d": ".sh", "/etc/fish/conf.d": ".fish"}

var userShellFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout",
	".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
	".config/fish/config.fish", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc",
	".pam_environment",
}

// Shell covers login and interactive shell startup files, system-wide and
// for every home directory, plus files pam_env reads at login.
func Shell(c *Context) []model.Finding {
	var out []model.Finding
	add := func(p, who string, root bool) {
		if !c.FS.Exists(p) {
			return
		}
		st, err := c.FS.Stat(p)
		if err != nil || st.IsDir() {
			return
		}
		f := model.Finding{Check: "shell", Technique: "T1546.004", Path: p, Entry: path.Base(p),
			Title: "shell startup file for " + who}
		fi := c.File(p)
		f.File = fi
		c.ScoreFile(&f, fi, root)
		if fi.PkgStatus != model.PkgVerified {
			c.CommandLines(&f, p, root)
		}
		out = append(out, f)
	}
	for _, p := range systemShellFiles {
		add(p, "all users", true)
	}
	for _, d := range []string{"/etc/profile.d", "/etc/fish/conf.d"} {
		for _, e := range c.FS.Files(d) {
			if strings.HasSuffix(e.Name, systemShellDirs[d]) {
				add(e.Path, "all users", true)
			}
		}
	}
	for _, u := range c.Homes() {
		for _, rel := range userShellFiles {
			add(path.Join(u.Home, rel), u.Name, u.UID == 0)
		}
	}
	return Finish(out)
}
