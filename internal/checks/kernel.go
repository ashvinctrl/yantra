package checks

import (
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// The kernel itself starts a few user-space programs as root: the core dump
// handler (kernel.core_pattern starting with "|"), the module loader helper
// (kernel.modprobe), the hotplug helper, and binfmt_misc interpreters for
// every program whose format they claim.

var sysctlFiles = []string{"/etc/sysctl.conf", "/etc/sysctl.d/*.conf", "/usr/lib/sysctl.d/*.conf", "/lib/sysctl.d/*.conf",
	"/usr/local/lib/sysctl.d/*.conf", "/run/sysctl.d/*.conf"}

var stockModprobe = map[string]bool{"/sbin/modprobe": true, "/usr/sbin/modprobe": true, "/bin/modprobe": true, "/usr/bin/modprobe": true}

// Kernel covers kernel-run helpers configured through sysctl and binfmt_misc
// registrations, from configuration files and, on a live system, /proc.
func Kernel(c *Context) []model.Finding {
	var out []model.Finding
	wsl := c.isWSL()
	helper := func(f *model.Finding, key, val string) {
		switch key {
		case "kernel.core_pattern":
			if !strings.HasPrefix(val, "|") {
				return
			}
			cmd := strings.TrimSpace(strings.TrimPrefix(val, "|"))
			f.Title = "kernel pipes core dumps to " + firstField(cmd)
			if wsl && firstField(cmd) == "/wsl-capture-crash" {
				f.Reasons = append(f.Reasons, "WSL's crash handler, provided by the WSL host")
				return
			}
			if !c.trustedProgram(cmd) {
				f.Raise(model.High, "the kernel runs this program as root every time any process crashes")
			}
			c.Command(f, cmd, true)
		case "kernel.modprobe", "kernel.hotplug":
			if val == "" || key == "kernel.modprobe" && stockModprobe[val] {
				return
			}
			f.Title = key + " set to " + val
			f.Raise(model.High, "the kernel runs this program as root whenever it "+map[string]string{
				"kernel.modprobe": "needs a module (any user can trigger that)", "kernel.hotplug": "sends a hotplug event"}[key])
			c.Command(f, val, true)
		}
	}
	seenConf := map[string]bool{}
	for _, pat := range sysctlFiles {
		for _, p := range c.globAll(pat) {
			if r, err := c.FS.Resolve(p); err != nil || seenConf[r] {
				continue
			} else {
				seenConf[r] = true
			}
			fi := c.File(p)
			c.Lines(p, func(n int, l string) {
				t := strings.TrimSpace(l)
				if t == "" || t[0] == '#' || t[0] == ';' {
					return
				}
				k, v, ok := strings.Cut(t, "=")
				if !ok {
					return
				}
				key := strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(k), "-"), "/", ".")
				f := model.Finding{Check: "kernel", Technique: "T1546", Path: p, Line: n, Entry: key + "=" + strings.TrimSpace(v), File: fi}
				helper(&f, key, strings.TrimSpace(v))
				if f.Title != "" {
					c.ScoreFile(&f, fi, true)
					out = append(out, f)
				}
			})
		}
	}
	if c.FS.Live() {
		for _, key := range []string{"kernel.core_pattern", "kernel.modprobe", "kernel.hotplug"} {
			p := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
			b, _, err := c.FS.ReadFile(p)
			if err != nil {
				continue
			}
			v := strings.TrimSpace(string(b))
			f := model.Finding{Check: "kernel", Technique: "T1546", Path: p, Entry: key + "=" + v}
			helper(&f, key, v)
			if f.Title != "" {
				f.Title += " (running kernel)"
				out = append(out, f)
			}
		}
	}
	out = append(out, c.binfmt(wsl)...)
	if c.FS.Live() {
		out = append(out, c.bpfPins()...)
	}
	return Finish(out)
}

func firstField(s string) string {
	if fs := strings.Fields(s); len(fs) > 0 {
		return fs[0]
	}
	return ""
}

func (c *Context) isWSL() bool {
	if !c.FS.Live() {
		return false
	}
	b, _, err := c.FS.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft")
}

type binfmtReg struct {
	name, interp, flags, src string
	line                     int
}

// binfmt reads registrations from systemd's binfmt.d, from binfmt-support's
// database and, on a live system, from the kernel.
func (c *Context) binfmt(wsl bool) []model.Finding {
	var regs []binfmtReg
	seen := map[string]bool{}
	for _, pat := range []string{"/etc/binfmt.d/*.conf", "/usr/lib/binfmt.d/*.conf", "/lib/binfmt.d/*.conf", "/run/binfmt.d/*.conf", "/usr/local/lib/binfmt.d/*.conf"} {
		for _, p := range c.globAll(pat) {
			if r, err := c.FS.Resolve(p); err != nil || seen[r] {
				continue
			} else {
				seen[r] = true
			}
			c.Lines(p, func(n int, l string) {
				t := strings.TrimSpace(l)
				if len(t) < 2 || t[0] == '#' || t[0] == ';' {
					return
				}
				fs := strings.Split(t[1:], t[:1]) // the first character is the separator
				if len(fs) < 6 {
					return
				}
				r := binfmtReg{name: fs[0], interp: fs[5], src: p, line: n}
				if len(fs) > 6 {
					r.flags = fs[6]
				}
				regs = append(regs, r)
			})
		}
	}
	for _, p := range c.globAll("/var/lib/binfmts/*") {
		var lines []string
		c.Lines(p, func(_ int, l string) { lines = append(lines, l) })
		if len(lines) >= 6 {
			r := binfmtReg{name: path.Base(p), interp: strings.TrimSpace(lines[5]), src: p, line: 6}
			if len(lines) >= 8 && strings.TrimSpace(lines[7]) == "yes" {
				r.flags = "C"
			}
			regs = append(regs, r)
		}
	}
	if c.FS.Live() {
		for _, e := range c.FS.Files("/proc/sys/fs/binfmt_misc") {
			if e.Name == "register" || e.Name == "status" {
				continue
			}
			r := binfmtReg{name: e.Name, src: e.Path}
			c.Lines(e.Path, func(_ int, l string) {
				switch {
				case strings.HasPrefix(l, "interpreter "):
					r.interp = strings.TrimPrefix(l, "interpreter ")
				case strings.HasPrefix(l, "flags: "):
					r.flags = strings.TrimPrefix(l, "flags: ")
				case l == "disabled":
					r.interp = ""
				}
			})
			if r.interp != "" {
				regs = append(regs, r)
			}
		}
	}
	var out []model.Finding
	for _, r := range regs {
		f := model.Finding{Check: "kernel", Technique: "T1546", Path: r.src, Line: r.line, Entry: r.name + " " + r.interp + " " + r.flags,
			Title: "binfmt_misc format " + r.name + " runs through " + r.interp}
		if !strings.HasPrefix(r.src, "/proc/") {
			f.File = c.File(r.src)
		}
		if wsl && r.interp == "/init" && strings.HasPrefix(r.name, "WSLInterop") {
			f.Reasons = append(f.Reasons, "WSL's Windows interop handler")
			out = append(out, f)
			continue
		}
		fi := c.File(r.interp)
		f.Targets = append(f.Targets, fi)
		c.ScoreFile(&f, fi, true)
		if fi.Exists && fi.PkgStatus == model.PkgUnowned {
			f.Raise(model.Medium, "every program in this format is run through "+r.interp+", which no package ships")
			if strings.ContainsAny(r.flags, "C") {
				f.Raise(model.High, "the C flag runs the interpreter with the matched program's setuid rights: an unowned interpreter gets root from any setuid file it claims")
			}
		}
		out = append(out, f)
	}
	return out
}

// bpfPins lists BPF objects pinned in bpffs, which stay loaded with no
// process holding them.
func (c *Context) bpfPins() []model.Finding {
	var out []model.Finding
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		ents, _ := c.FS.ReadDir(dir)
		for _, e := range ents {
			if e.Info.IsDir() {
				if depth < 4 {
					walk(e.Path, depth+1)
				}
				continue
			}
			f := model.Finding{Check: "kernel", Technique: "T1547.006", Path: e.Path, Entry: e.Name,
				Title: "pinned BPF object " + e.Name}
			f.Raise(model.Low, "a pinned BPF program or map survives without any process; confirm which tool pinned it")
			out = append(out, f)
		}
	}
	walk("/sys/fs/bpf", 0)
	return out
}
