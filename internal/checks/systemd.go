package checks

import (
	"fmt"
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

var (
	systemUnitDirs = []string{"/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	vendorUnitDirs = []string{"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	systemUserDirs = []string{"/etc/systemd/user", "/usr/local/lib/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user"}
	generatorDirs  = []string{
		"/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators",
		"/usr/lib/systemd/system-generators", "/lib/systemd/system-generators",
		"/etc/systemd/user-generators", "/usr/local/lib/systemd/user-generators",
		"/usr/lib/systemd/user-generators", "/lib/systemd/user-generators",
	}
	unitSuffixes = []string{".service", ".timer", ".socket", ".path", ".mount", ".automount", ".target", ".swap", ".slice", ".scope"}
)

type unit struct {
	path    string
	execs   []string // Exec*= values, prefixes stripped
	user    string
	timer   map[string]string
	trigger string // Unit= of a timer/path/socket
	envs    []string
}

func isUnitName(n string) bool {
	for _, s := range unitSuffixes {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

func (c *Context) parseUnit(p string) *unit {
	u := &unit{path: p, timer: map[string]string{}}
	section := ""
	c.LogicalLines(p, func(_ int, l string) {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' || t[0] == ';' {
			return
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = t
			return
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(k, "Exec") && k != "ExecSearchPath":
			if v == "" {
				u.execs = nil // an empty assignment resets the list
				return
			}
			u.execs = append(u.execs, strings.TrimLeft(v, "@-:+!"))
		case k == "User":
			u.user = v
		case k == "Environment" || k == "EnvironmentFile":
			u.envs = append(u.envs, k+"="+v)
		case k == "Unit" && (section == "[Timer]" || section == "[Path]" || section == "[Socket]"):
			u.trigger = v
		case section == "[Timer]" && strings.HasPrefix(k, "On"):
			u.timer[k] = v
		}
	})
	return u
}

// Systemd inventories everything systemd will start: enabled units (the
// .wants/.requires links), units admins placed in /etc, unit files in vendor
// directories that no package owns, drop-in overrides, timers and
// generators. Per-user units under each home are included.
func Systemd(c *Context) []model.Finding {
	var out []model.Finding
	seenUnit := map[string]int{} // resolved unit path -> index in out

	addUnit := func(p, via string, userScope bool, runAs string) {
		resolved, err := c.FS.Resolve(p)
		if resolved == "/dev/null" {
			return // masked; images often have an empty /dev, so check the name
		}
		if err != nil {
			f := model.Finding{Check: "systemd", Technique: "T1543.002", Path: p, Entry: via,
				Title: "enabled unit points at a missing file", Severity: model.Low}
			f.Reasons = []string{"link target does not exist: " + resolved}
			out = append(out, f)
			return
		}
		// One entry per unit file, however many links enable it.
		if i, ok := seenUnit[resolved]; ok {
			out[i].Reasons = append(out[i].Reasons, "also "+via)
			return
		}
		seenUnit[resolved] = len(out)
		out = append(out, c.unitFinding(p, resolved, via, userScope, runAs)...)
	}

	seenDir := map[string]bool{}
	scanScope := func(dirs []string, userScope bool, runAs string, includeVendorUnowned bool) {
		for _, dir := range dirs {
			// /lib/systemd/system and /usr/lib/systemd/system are one
			// directory on merged-/usr systems; scan it once.
			if r, err := c.FS.Resolve(dir); err != nil || seenDir[r] {
				continue
			} else {
				seenDir[r] = true
			}
			ents, _ := c.FS.ReadDir(dir)
			for _, e := range ents {
				switch {
				case e.Info.IsDir() && (strings.HasSuffix(e.Name, ".wants") || strings.HasSuffix(e.Name, ".requires") || strings.HasSuffix(e.Name, ".upholds")):
					for _, l := range c.FS.Files(e.Path) {
						addUnit(l.Path, "enabled via "+e.Path, userScope, runAs)
					}
				case e.Info.IsDir() && strings.HasSuffix(e.Name, ".d"):
					for _, d := range c.FS.Files(e.Path) {
						if strings.HasSuffix(d.Name, ".conf") {
							out = append(out, c.dropIn(d.Path, strings.TrimSuffix(e.Name, ".d"), userScope, runAs))
						}
					}
				case !e.Info.IsDir() && isUnitName(e.Name):
					if isVendorDir(dir) {
						if !includeVendorUnowned {
							continue
						}
						fi := c.File(e.Path)
						if fi.PkgStatus != model.PkgUnowned && fi.PkgStatus != model.PkgModified {
							continue // shipped by a package and unchanged; reached via .wants if enabled
						}
					}
					addUnit(e.Path, "unit file in "+dir, userScope, runAs)
				}
			}
		}
	}

	scanScope(systemUnitDirs, false, "root", c.Pkg.Available())
	scanScope(systemUserDirs, true, "", c.Pkg.Available())
	for _, u := range c.Homes() {
		scanScope([]string{
			path.Join(u.Home, ".config/systemd/user"),
			path.Join(u.Home, ".local/share/systemd/user"),
		}, true, u.Name, false)
	}

	for _, dir := range generatorDirs {
		for _, e := range c.FS.Files(dir) {
			if r, _ := c.FS.Resolve(e.Path); r == "/dev/null" {
				continue // masked generator
			}
			f := model.Finding{Check: "systemd", Technique: "T1543.002", Path: e.Path, Entry: e.Name,
				Title: "systemd generator (runs early at every boot and daemon-reload)"}
			fi := c.File(e.Path)
			f.File = fi
			c.ScoreFile(&f, fi, true)
			if fi.PkgStatus == model.PkgUnowned {
				f.Raise(model.Medium, "generator not shipped by any package")
			}
			if strings.HasPrefix(dir, "/etc/") {
				f.Raise(model.Low, "generator placed in /etc (rare outside custom builds)")
			}
			if fi.PkgStatus != model.PkgVerified {
				c.ScanScript(&f, e.Path)
			}
			out = append(out, f)
		}
	}
	return Finish(out)
}

func (c *Context) unitFinding(p, resolved, via string, userScope bool, runAs string) []model.Finding {
	u := c.parseUnit(resolved)
	name := path.Base(p)
	tech := "T1543.002"
	if strings.HasSuffix(name, ".timer") {
		tech = "T1053.006"
	}
	f := model.Finding{Check: "systemd", Technique: tech, Path: p, Entry: via,
		Title: "systemd unit " + name}
	if userScope {
		f.Title = "user systemd unit " + name
	}
	fi := c.File(p)
	if resolved != p {
		fi.Path = resolved
		f.Entry = via + " -> " + resolved
	}
	f.File = fi
	root := !userScope && (u.user == "" || u.user == "root" || u.user == "0")
	if userScope && runAs == "root" {
		root = true
	}
	c.ScoreFile(&f, fi, root)
	if fi.PkgStatus == model.PkgUnowned && isVendorPath(resolved) {
		f.Raise(model.Medium, "unit file in a vendor directory that no package owns")
	}
	verified := fi.PkgStatus == model.PkgVerified
	if len(u.timer) > 0 {
		var parts []string
		for k, v := range u.timer {
			parts = append(parts, k+"="+v)
		}
		f.Title += " (" + strings.Join(sortStrings(parts), ", ") + ")"
	}
	if !verified {
		for _, e := range u.execs {
			c.Command(&f, e, root)
		}
		for _, e := range u.envs {
			c.Command(&f, e, root)
		}
	}
	// Timers, paths and sockets start another unit: score what they start.
	if strings.HasSuffix(name, ".timer") || strings.HasSuffix(name, ".path") || strings.HasSuffix(name, ".socket") {
		target := u.trigger
		if target == "" {
			base := strings.TrimSuffix(name, path.Ext(name))
			target = base + ".service"
			if strings.HasSuffix(name, ".socket") && strings.Contains(base, "@") {
				target = ""
			}
		}
		if target != "" {
			dirs := systemUnitDirs
			if userScope {
				dirs = systemUserDirs
			}
			for _, d := range dirs {
				sp := path.Join(d, target)
				if !c.FS.Exists(sp) {
					continue
				}
				sfi := c.File(sp)
				f.Targets = append(f.Targets, sfi)
				c.ScoreFile(&f, sfi, root)
				if sfi.PkgStatus != model.PkgVerified {
					su := c.parseUnit(sp)
					for _, e := range su.execs {
						c.Command(&f, e, root)
					}
				}
				break
			}
		}
	}
	return []model.Finding{f}
}

func isVendorDir(d string) bool {
	switch d {
	case "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
		"/usr/local/lib/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user":
		return true
	}
	return false
}

func isVendorPath(p string) bool {
	for _, d := range append(append([]string{}, vendorUnitDirs...), "/usr/lib/systemd/user", "/lib/systemd/user") {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func (c *Context) dropIn(p, unitName string, userScope bool, runAs string) model.Finding {
	f := model.Finding{Check: "systemd", Technique: "T1543.002", Path: p, Entry: unitName,
		Title: fmt.Sprintf("drop-in override for %s", unitName)}
	fi := c.File(p)
	f.File = fi
	u := c.parseUnit(p)
	root := !userScope && (u.user == "" || u.user == "root")
	if userScope && runAs == "root" {
		root = true
	}
	c.ScoreFile(&f, fi, root)
	if fi.PkgStatus == model.PkgVerified {
		return f
	}
	if len(u.execs) > 0 {
		f.Raise(model.Low, "drop-in replaces or adds the commands of "+unitName)
	}
	for _, e := range u.execs {
		c.Command(&f, e, root)
	}
	for _, e := range u.envs {
		c.Command(&f, e, root)
	}
	return f
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}
