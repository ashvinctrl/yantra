package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// scriptDir inventories a directory of executables that something runs as
// root (motd scripts, NetworkManager dispatcher, init.d...).
func (c *Context) scriptDir(dir, check, tech, title string, recurse bool, unownedSev model.Severity) []model.Finding {
	var out []model.Finding
	ents, _ := c.FS.ReadDir(dir)
	for _, e := range ents {
		if e.Info.IsDir() {
			if recurse {
				out = append(out, c.scriptDir(e.Path, check, tech, title, false, unownedSev)...)
			}
			continue
		}
		f := model.Finding{Check: check, Technique: tech, Path: e.Path, Entry: e.Name, Title: title + ": " + e.Name}
		fi := c.File(e.Path)
		f.File = fi
		c.ScoreFile(&f, fi, true)
		if fi.PkgStatus == model.PkgUnowned && unownedSev > model.Info {
			f.Raise(unownedSev, "not shipped by any package")
		}
		if fi.PkgStatus != model.PkgVerified {
			c.CommandLines(&f, e.Path, true)
		}
		out = append(out, f)
	}
	return out
}

// Boot covers rc.local, SysV init scripts, motd scripts and NetworkManager
// dispatcher scripts: all run as root without a unit file of their own.
func Boot(c *Context) []model.Finding {
	var out []model.Finding
	for _, p := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		st, err := c.FS.Stat(p)
		if err != nil || st.IsDir() {
			continue
		}
		f := model.Finding{Check: "boot", Technique: "T1037.004", Path: p, Entry: path.Base(p), Title: "rc.local boot script"}
		fi := c.File(p)
		f.File = fi
		c.ScoreFile(&f, fi, true)
		if st.Mode()&0o111 != 0 {
			f.Raise(model.Low, "rc.local is executable, so systemd runs it at boot")
		} else {
			f.Reasons = append(f.Reasons, "not executable: systemd's rc-local generator ignores it")
		}
		c.CommandLines(&f, p, true)
		out = append(out, f)
	}
	out = append(out, c.scriptDir("/etc/init.d", "boot", "T1037.004", "SysV init script", false, model.Low)...)
	out = append(out, c.scriptDir("/etc/update-motd.d", "boot", "T1037", "motd script (runs as root at every SSH login)", false, model.Low)...)
	out = append(out, c.scriptDir("/etc/NetworkManager/dispatcher.d", "boot", "T1037", "NetworkManager dispatcher script", true, model.Low)...)
	out = append(out, c.bootConfig()...)
	return Finish(out)
}

var udevRun = regexp.MustCompile(`\b(RUN|PROGRAM|IMPORT\{program\})(\{(program|builtin)\})?\s*\+?=\s*"([^"]*)"`)

// Udev covers RUN and PROGRAM keys in udev rules, which run as root when a
// matching device event fires (including at every boot).
func Udev(c *Context) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, d := range []string{"/etc/udev/rules.d", "/usr/local/lib/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d"} {
		r, err := c.FS.Resolve(d)
		if err != nil || seen[r] {
			continue
		}
		seen[r] = true
		for _, e := range c.FS.Files(d) {
			if !strings.HasSuffix(e.Name, ".rules") {
				continue
			}
			fi := c.File(e.Path)
			if fi.PkgStatus == model.PkgVerified {
				continue
			}
			c.LogicalLines(e.Path, func(n int, l string) {
				if isComment(l) {
					return
				}
				for _, m := range udevRun.FindAllStringSubmatch(l, -1) {
					if m[3] == "builtin" {
						continue
					}
					f := model.Finding{Check: "udev", Technique: "T1546.017", Path: e.Path, Line: n, Entry: m[0],
						Title: "udev rule runs a program", File: fi}
					c.ScoreFile(&f, fi, true)
					cmd := m[4]
					if !strings.HasPrefix(cmd, "/") {
						cmd = "/usr/lib/udev/" + cmd // relative programs resolve against the udev dir
					}
					c.Command(&f, cmd, true)
					if fi.PkgStatus == model.PkgUnowned && (d == "/usr/lib/udev/rules.d" || d == "/lib/udev/rules.d") {
						f.Raise(model.Medium, "rules file in a vendor directory that no package owns")
					}
					out = append(out, f)
				}
			})
		}
	}
	return Finish(out)
}

// Autostart covers XDG autostart entries started by desktop sessions.
func Autostart(c *Context) []model.Finding {
	var out []model.Finding
	scan := func(dir, who string, root bool) {
		for _, e := range c.FS.Files(dir) {
			if !strings.HasSuffix(e.Name, ".desktop") {
				continue
			}
			fi := c.File(e.Path)
			var exec string
			hidden := false
			c.Lines(e.Path, func(_ int, l string) {
				k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
				if !ok {
					return
				}
				switch strings.TrimSpace(k) {
				case "Exec":
					if exec == "" {
						exec = strings.TrimSpace(v)
					}
				case "Hidden":
					hidden = hidden || strings.EqualFold(strings.TrimSpace(v), "true")
				case "X-GNOME-Autostart-enabled":
					hidden = hidden || strings.EqualFold(strings.TrimSpace(v), "false")
				}
			})
			if hidden || exec == "" {
				continue
			}
			f := model.Finding{Check: "autostart", Technique: "T1547.013", Path: e.Path, Entry: exec,
				Title: "desktop autostart for " + who + ": " + e.Name, File: fi}
			c.ScoreFile(&f, fi, root)
			if fi.PkgStatus != model.PkgVerified {
				c.Command(&f, exec, root)
			}
			out = append(out, f)
		}
	}
	scan("/etc/xdg/autostart", "all users", false)
	for _, u := range c.Homes() {
		scan(path.Join(u.Home, ".config/autostart"), u.Name, u.UID == 0)
	}
	return Finish(out)
}

// At covers pending at(1) jobs.
func At(c *Context) []model.Finding {
	var out []model.Finding
	for _, d := range []string{"/var/spool/cron/atjobs", "/var/spool/at"} {
		for _, e := range c.FS.Files(d) {
			if strings.HasPrefix(e.Name, ".") || e.Name == "spool" {
				continue
			}
			f := model.Finding{Check: "at", Technique: "T1053.002", Path: e.Path, Entry: e.Name, Title: "pending at job " + e.Name}
			fi := c.File(e.Path)
			f.File = fi
			f.Raise(model.Low, "at jobs are rare on servers; confirm who queued it")
			c.CommandLines(&f, e.Path, c.rootOwned(fi.UID))
			out = append(out, f)
		}
	}
	return Finish(out)
}

var aptHook = regexp.MustCompile(`(?i)((DPkg|APT)::[A-Za-z:-]*(Pre-Invoke|Post-Invoke|Post-Invoke-Success|Pre-Install-Pkgs|Update::Pre-Invoke|Update::Post-Invoke))`)
var quoted = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// PackageHooks covers apt hooks, which run as root on every apt or dpkg run.
func PackageHooks(c *Context) []model.Finding {
	var out []model.Finding
	for _, e := range c.FS.Files("/etc/apt/apt.conf.d") {
		fi := c.File(e.Path)
		data, _, err := c.FS.ReadFile(e.Path)
		if err != nil {
			continue
		}
		text := stripAptComments(string(data))
		locs := aptHook.FindAllStringIndex(text, -1)
		for i, loc := range locs {
			end := len(text)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			block := text[loc[1]:end]
			if j := strings.Index(block, "};"); j >= 0 {
				block = block[:j]
			}
			name := text[loc[0]:loc[1]]
			for _, q := range quoted.FindAllStringSubmatch(block, -1) {
				cmd := strings.ReplaceAll(q[1], `\"`, `"`)
				f := model.Finding{Check: "pkghooks", Technique: "T1546", Path: e.Path, Entry: name + " " + cmd,
					Title: "apt hook " + name, File: fi}
				c.ScoreFile(&f, fi, true)
				if fi.PkgStatus == model.PkgUnowned {
					f.Raise(model.Low, "hook file not shipped by any package")
				}
				if fi.PkgStatus != model.PkgVerified {
					c.Command(&f, cmd, true)
				}
				out = append(out, f)
			}
		}
	}
	out = append(out, c.configs("pkghooks", pkgConfigs)...)
	out = append(out, c.hooks("pkghooks", pkgHookDirs)...)
	return Finish(out)
}

var pkgConfigs = []configSpec{
	{tech: "T1546", files: []string{"/etc/dpkg/dpkg.cfg", "/etc/dpkg/dpkg.cfg.d/*"}, rules: []directive{
		d(`^(pre|post)-invoke\s*=?\s*['"]?(?P<cmd>[^'"]+)`, "dpkg hook", model.Low, "dpkg runs this as root before or after every package operation"),
	}},
	{tech: "T1546", files: []string{"/etc/pacman.d/hooks/*.hook", "/usr/share/libalpm/hooks/*.hook"}, rules: []directive{
		d(`^Exec\s*=\s*(?P<cmd>.+)$`, "pacman hook", model.Low, "pacman runs this as root on matching package transactions"),
	}},
	{tech: "T1546", files: []string{"/etc/dnf/plugins/*.conf", "/etc/yum/pluginconf.d/*.conf"}, rules: []directive{
		{re: mustRe(`^enabled\s*=\s*(1|true|yes)\b`), title: "dnf/yum plugin enabled", sev: model.Low,
			why: "enabled by a config file that is not an unmodified package copy; the plugin runs as root on every dnf/yum run", noCmd: true},
	}},
}

var pkgHookDirs = []hookSpec{
	{tech: "T1546", title: "dnf plugin (runs as root on every dnf run)", paths: []string{"/usr/lib/python3*/site-packages/dnf-plugins", "/usr/lib64/python3*/site-packages/dnf-plugins"},
		suffix: ".py", unowned: model.Medium},
	{tech: "T1546", title: "yum plugin (runs as root on every yum run)", paths: []string{"/usr/lib/yum-plugins", "/usr/share/yum-plugins"}, suffix: ".py", unowned: model.Medium},
	{tech: "T1546", title: "apk commit hook (runs as root around every apk transaction)", paths: []string{"/etc/apk/commit_hooks.d"}, execOnly: true, unowned: model.Low},
}

func stripAptComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}
