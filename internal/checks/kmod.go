package checks

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// kernelModules maps module name -> file for every kernel under /lib/modules,
// using modules.dep (and modules.builtin for built-ins).
type kernelModules struct {
	files   map[string]string
	builtin map[string]bool
	release string
}

func modName(file string) string {
	b := path.Base(file)
	for _, ext := range []string{".zst", ".xz", ".gz"} {
		b = strings.TrimSuffix(b, ext)
	}
	b = strings.TrimSuffix(b, ".ko")
	return strings.ReplaceAll(b, "-", "_")
}

func (c *Context) loadKernelModules(release string) *kernelModules {
	km := &kernelModules{files: map[string]string{}, builtin: map[string]bool{}, release: release}
	base := "/lib/modules"
	ents, _ := c.FS.ReadDir(base)
	for _, e := range ents {
		if release != "" && e.Name != release {
			continue
		}
		dir := path.Join(base, e.Name)
		c.Lines(path.Join(dir, "modules.dep"), func(_ int, l string) {
			f, _, _ := strings.Cut(l, ":")
			if f == "" {
				return
			}
			full := f
			if !strings.HasPrefix(f, "/") {
				full = path.Join(dir, f)
			}
			km.files[modName(f)] = full
		})
		c.Lines(path.Join(dir, "modules.builtin"), func(_ int, l string) {
			km.builtin[modName(l)] = true
		})
	}
	return km
}

// KernelModules covers modules loaded at boot, modprobe install hooks and,
// on a live host, loaded modules with no file on disk and the taint flags.
func KernelModules(c *Context) []model.Finding {
	var out []model.Finding
	all := c.loadKernelModules("")

	lists := []string{"/etc/modules"}
	for _, d := range []string{"/etc/modules-load.d", "/usr/lib/modules-load.d", "/lib/modules-load.d", "/usr/local/lib/modules-load.d"} {
		for _, e := range c.FS.Files(d) {
			if strings.HasSuffix(e.Name, ".conf") {
				lists = append(lists, e.Path)
			}
		}
	}
	seenList := map[string]bool{}
	for _, p := range lists {
		r, err := c.FS.Resolve(p)
		if err != nil || seenList[r] {
			continue
		}
		seenList[r] = true
		fi := c.File(p)
		c.Lines(p, func(n int, l string) {
			if isComment(l) || strings.HasPrefix(strings.TrimSpace(l), ";") {
				return
			}
			name := strings.Fields(l)[0]
			f := model.Finding{Check: "kmod", Technique: "T1547.006", Path: p, Line: n, Entry: name,
				Title: "kernel module loaded at boot: " + name, File: fi}
			key := strings.ReplaceAll(name, "-", "_")
			if mf, ok := all.files[key]; ok {
				mfi := c.File(mf)
				f.Targets = append(f.Targets, mfi)
				c.ScoreFile(&f, mfi, true)
				if mfi.PkgStatus == model.PkgUnowned {
					if strings.Contains(mf, "/updates/dkms/") || strings.Contains(mf, "/extra/") {
						f.Reasons = append(f.Reasons, "module built locally (DKMS or extra), not from a package")
					} else {
						f.Raise(model.Medium, mf+" is not shipped by any package")
					}
				}
			} else if !all.builtin[key] && len(all.files) > 0 {
				f.Raise(model.Low, "no kernel under /lib/modules provides "+name)
			} else if len(all.files) == 0 {
				c.Note("no /lib/modules/*/modules.dep found: could not check that boot-time modules come from an installed kernel")
			}
			out = append(out, f)
		})
	}

	for _, d := range []string{"/etc/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d", "/run/modprobe.d"} {
		for _, e := range c.FS.Files(d) {
			fi := c.File(e.Path)
			c.LogicalLines(e.Path, func(n int, l string) {
				fields := strings.Fields(l)
				if isComment(l) || len(fields) < 3 || (fields[0] != "install" && fields[0] != "remove") {
					return
				}
				cmd := strings.Join(fields[2:], " ")
				f := model.Finding{Check: "kmod", Technique: "T1547.006", Path: e.Path, Line: n, Entry: l,
					Title: fmt.Sprintf("modprobe %s hook for %s", fields[0], fields[1]), File: fi}
				switch {
				case fi.PkgStatus == model.PkgVerified:
					// shipped as-is by a package
				case isNoopCommand(cmd):
					// install foo /bin/false: the usual way to block a module
				default:
					f.Raise(model.Medium, "modprobe runs a custom command as root when "+fields[1]+" is loaded or removed")
					c.Command(&f, cmd, true)
				}
				if fi.PkgStatus == model.PkgVerified && f.Severity == model.Info {
					return
				}
				out = append(out, f)
			})
		}
	}

	if c.FS.Live() {
		out = append(out, c.liveModules()...)
	}
	return Finish(out)
}

func isNoopCommand(cmd string) bool {
	switch strings.TrimSpace(cmd) {
	case "/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true", "false", "true", "/sbin/true", "/bin/echo", "/usr/bin/echo":
		return true
	}
	return strings.HasPrefix(cmd, "/bin/echo ") || strings.HasPrefix(cmd, "/usr/bin/echo ")
}

var taintFlags = map[int]string{
	0:  "proprietary module loaded",
	12: "out-of-tree module loaded",
	13: "unsigned module loaded",
	15: "kernel live-patched",
}

func (c *Context) liveModules() []model.Finding {
	var out []model.Finding
	rel, _, _ := c.FS.ReadFile("/proc/sys/kernel/osrelease")
	release := strings.TrimSpace(string(rel))
	km := c.loadKernelModules(release)
	if len(km.files) == 0 {
		c.Note("no modules.dep for running kernel %q; loaded-module check skipped", release)
	} else {
		c.Lines("/proc/modules", func(_ int, l string) {
			fs := strings.Fields(l)
			if len(fs) == 0 {
				return
			}
			name := fs[0]
			if _, ok := km.files[name]; ok || km.builtin[name] {
				return
			}
			f := model.Finding{Check: "kmod", Technique: "T1547.006", Path: "/proc/modules", Entry: name,
				Title: "loaded kernel module with no file on disk: " + name}
			f.Raise(model.High, name+" is loaded but not present in /lib/modules/"+release+" (loaded from elsewhere or deleted after loading)")
			out = append(out, f)
		})
	}
	if t, _, err := c.FS.ReadFile("/proc/sys/kernel/tainted"); err == nil {
		v, _ := strconv.Atoi(strings.TrimSpace(string(t)))
		var why []string
		for bit, desc := range taintFlags {
			if v&(1<<bit) != 0 {
				why = append(why, desc)
			}
		}
		if len(why) > 0 {
			f := model.Finding{Check: "kmod", Technique: "T1547.006", Path: "/proc/sys/kernel/tainted",
				Entry: "tainted " + strconv.Itoa(v), Title: "kernel taint flags set"}
			f.Reasons = sortStrings(why)
			f.Raise(model.Low, "kernel is tainted; check that every out-of-tree or unsigned module is expected")
			out = append(out, f)
		}
	}
	return out
}
