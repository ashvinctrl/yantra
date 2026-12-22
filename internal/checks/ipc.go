package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

// DBus covers D-Bus activatable services, which the bus starts on demand
// (system services as root unless User= says otherwise), and system bus
// policy files.
func DBus(c *Context) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	scan := func(dir, who string, system, root bool) {
		for _, e := range c.FS.Files(dir) {
			if !strings.HasSuffix(e.Name, ".service") {
				continue
			}
			r, _ := c.FS.Resolve(e.Path)
			if seen[r] {
				continue
			}
			seen[r] = true
			fi := c.File(e.Path)
			if fi.PkgStatus == model.PkgVerified {
				continue
			}
			var exec, user, name string
			c.Lines(e.Path, func(_ int, l string) {
				k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
				if !ok {
					return
				}
				switch strings.TrimSpace(k) {
				case "Exec":
					exec = strings.TrimSpace(v)
				case "User":
					user = strings.TrimSpace(v)
				case "Name":
					name = strings.TrimSpace(v)
				}
			})
			if exec == "" {
				continue
			}
			runsRoot := root
			if system {
				runsRoot = user == "" || user == "root"
			}
			f := model.Finding{Check: "dbus", Technique: "T1543", Path: e.Path, Entry: exec,
				Title: "D-Bus service " + name + " for " + who, File: fi}
			c.ScoreFile(&f, fi, runsRoot)
			if fi.PkgStatus == model.PkgUnowned {
				sev, why := model.Low, "service file not shipped by any package"
				if system {
					sev, why = model.Medium, "system bus service not shipped by any package; the bus starts it on request"
					if runsRoot {
						why += ", as root"
					}
				}
				f.Raise(sev, why)
			}
			c.Command(&f, exec, runsRoot)
			out = append(out, f)
		}
	}
	for _, d := range []string{"/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/lib/dbus-1/system-services", "/usr/lib/dbus-1/system-services"} {
		scan(d, "the system bus", true, true)
	}
	for _, d := range []string{"/usr/share/dbus-1/services", "/usr/local/share/dbus-1/services"} {
		scan(d, "every user session", false, false)
	}
	for _, u := range c.Homes() {
		scan(path.Join(u.Home, ".local/share/dbus-1/services"), u.Name, false, u.UID == 0)
	}

	allowOwn := regexp.MustCompile(`<allow\s+[^>]*\bown(_prefix)?\s*=\s*"([^"]+)"`)
	for _, d := range []string{"/etc/dbus-1/system.d", "/usr/share/dbus-1/system.d", "/usr/local/share/dbus-1/system.d"} {
		for _, e := range c.FS.Files(d) {
			if !strings.HasSuffix(e.Name, ".conf") {
				continue
			}
			fi := c.File(e.Path)
			if fi.PkgStatus != model.PkgUnowned {
				continue
			}
			data, _, err := c.FS.ReadFile(e.Path)
			if err != nil {
				continue
			}
			names := []string{}
			for _, m := range allowOwn.FindAllStringSubmatch(string(data), -1) {
				names = append(names, m[2])
			}
			f := model.Finding{Check: "dbus", Technique: "T1543", Path: e.Path, Entry: strings.Join(names, " "),
				Title: "D-Bus system policy " + e.Name, File: fi}
			f.Raise(model.Low, "system bus policy not shipped by any package")
			out = append(out, f)
		}
	}
	return Finish(out)
}

var (
	polkitYes   = regexp.MustCompile(`polkit\.Result\.(YES|AUTH_SELF\b|AUTH_SELF_KEEP)`)
	polkitSpawn = regexp.MustCompile(`polkit\.spawn\s*\(`)
	pklaResult  = regexp.MustCompile(`(?i)^Result(Any|Inactive|Active)\s*=\s*yes\s*$`)
)

// Polkit covers authorization rules that let users run privileged actions
// (as root, through polkit-aware services) without a password.
func Polkit(c *Context) []model.Finding {
	var out []model.Finding
	for _, d := range []string{"/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d", "/usr/local/share/polkit-1/rules.d"} {
		for _, e := range c.FS.Files(d) {
			if !strings.HasSuffix(e.Name, ".rules") {
				continue
			}
			fi := c.File(e.Path)
			if fi.PkgStatus == model.PkgVerified {
				continue
			}
			data, _, err := c.FS.ReadFile(e.Path)
			if err != nil {
				continue
			}
			text := stripJSComments(string(data))
			f := model.Finding{Check: "polkit", Technique: "T1548", Path: e.Path, Entry: e.Name,
				Title: "polkit rule " + e.Name, File: fi}
			c.ScoreFile(&f, fi, true)
			if polkitYes.MatchString(text) {
				switch {
				case !strings.Contains(text, "subject.") && !strings.Contains(text, "action.id"):
					f.Raise(model.High, "returns YES without looking at the user or the action: any local user, any privileged action, no password")
				case !strings.Contains(text, "subject."):
					f.Raise(model.High, "returns YES without checking who is asking")
				case fi.PkgStatus == model.PkgUnowned:
					f.Raise(model.Medium, "grants actions without a password; not shipped by any package")
				default:
					f.Raise(model.Low, "grants actions without a password")
				}
			} else if fi.PkgStatus == model.PkgUnowned {
				f.Reasons = append(f.Reasons, "not shipped by any package")
			}
			if polkitSpawn.MatchString(text) {
				f.Raise(model.Medium, "runs a program from inside the authorization rule (polkit.spawn)")
			}
			for _, h := range heur.Text(text) {
				f.Raise(h.Severity, h.Reason)
			}
			out = append(out, f)
		}
	}
	// Legacy local authority files.
	for _, pat := range []string{"/etc/polkit-1/localauthority/*/*.pkla", "/var/lib/polkit-1/localauthority/*/*.pkla"} {
		for _, p := range c.globAll(pat) {
			fi := c.File(p)
			if fi.PkgStatus == model.PkgVerified {
				continue
			}
			var section, identity, action string
			start := 0
			flush := func(granted bool) {
				if !granted {
					return
				}
				f := model.Finding{Check: "polkit", Technique: "T1548", Path: p, Line: start, Entry: section + " " + identity + " " + action,
					Title: "polkit local authority grant [" + section + "]", File: fi}
				c.ScoreFile(&f, fi, true)
				wide := strings.Contains(identity, "unix-user:*") || strings.Contains(identity, "unix-group:*")
				switch {
				case wide && (action == "*" || strings.HasSuffix(action, ".*")):
					f.Raise(model.High, "every user may run "+action+" without a password")
				case wide || action == "*":
					f.Raise(model.High, "grants "+action+" to "+identity+" without a password")
				default:
					f.Raise(model.Medium, "grants "+action+" to "+identity+" without a password")
				}
				out = append(out, f)
			}
			granted := false
			c.Lines(p, func(n int, l string) {
				t := strings.TrimSpace(l)
				if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
					flush(granted)
					section, identity, action, granted, start = strings.Trim(t, "[]"), "", "", false, n
					return
				}
				k, v, _ := strings.Cut(t, "=")
				switch strings.TrimSpace(k) {
				case "Identity":
					identity = strings.TrimSpace(v)
				case "Action":
					action = strings.TrimSpace(v)
				}
				if pklaResult.MatchString(t) {
					granted = true
				}
			})
			flush(granted)
		}
	}
	return Finish(out)
}

func stripJSComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
			continue
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}
