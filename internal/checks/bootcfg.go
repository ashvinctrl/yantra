package checks

import (
	"path"
	"strconv"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

var stockInit = map[string]bool{"/sbin/init": true, "/lib/systemd/systemd": true, "/usr/lib/systemd/systemd": true,
	"/bin/systemd": true, "/usr/sbin/init": true, "/init": true, "/sbin/openrc-init": true, "/bin/sh": true}

// kernelArgs scores kernel command-line words: a different init is a
// program that runs as PID 1 before anything else; the others turn off a
// security control at every boot.
func kernelArgs(f *model.Finding, args string) {
	for _, w := range strings.Fields(strings.Trim(args, `"'`)) {
		k, v, _ := strings.Cut(w, "=")
		switch k {
		case "init", "rdinit":
			if !stockInit[v] {
				f.Raise(model.High, "the kernel starts "+v+" as PID 1 ("+k+"=) at every boot")
			}
		case "module.sig_enforce", "enforcing", "selinux", "apparmor", "audit":
			if v == "0" {
				f.Raise(model.Medium, w+" turns off a security control at every boot")
			}
		case "security":
			if v == "none" || v == "" {
				f.Raise(model.Medium, w+" turns off the Linux security module at every boot")
			}
		case "lockdown":
			if v == "none" {
				f.Raise(model.Low, w+" turns off kernel lockdown")
			}
		}
	}
}

// bootConfig covers the kernel command line (GRUB defaults and generated
// configs), mount helpers that /etc/fstab makes root run, and tmpfiles.d
// lines that write files at every boot.
func (c *Context) bootConfig() []model.Finding {
	var out []model.Finding
	for _, p := range append([]string{"/etc/default/grub"}, c.globAll("/etc/default/grub.d/*.cfg")...) {
		fi := c.File(p)
		c.Lines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			k, v, ok := strings.Cut(t, "=")
			if !ok || !strings.HasPrefix(k, "GRUB_CMDLINE_LINUX") {
				return
			}
			f := model.Finding{Check: "boot", Technique: "T1542", Path: p, Line: n, Entry: t, Title: "kernel command line (" + k + ")", File: fi}
			kernelArgs(&f, v)
			if f.Severity > model.Info {
				out = append(out, f)
			}
		})
	}
	for _, p := range []string{"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/efi/EFI/*/grub.cfg"} {
		for _, q := range c.globAll(p) {
			fi := c.File(q)
			c.Lines(q, func(n int, l string) {
				t := strings.TrimSpace(l)
				if !strings.HasPrefix(t, "linux") {
					return
				}
				f := model.Finding{Check: "boot", Technique: "T1542", Path: q, Line: n, Entry: clip(t, 300), Title: "generated GRUB kernel line", File: fi}
				kernelArgs(&f, t)
				if f.Severity > model.Info {
					out = append(out, f)
				}
			})
		}
	}
	for _, p := range c.globAll("/boot/loader/entries/*.conf") {
		fi := c.File(p)
		c.Lines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			if !strings.HasPrefix(t, "options") {
				return
			}
			f := model.Finding{Check: "boot", Technique: "T1542", Path: p, Line: n, Entry: clip(t, 300), Title: "boot loader entry options", File: fi}
			kernelArgs(&f, strings.TrimPrefix(t, "options"))
			if f.Severity > model.Info {
				out = append(out, f)
			}
		})
	}

	// mount(8) runs /sbin/mount.<type> as root for every filesystem of that
	// type, including those mounted from /etc/fstab at boot.
	fstabTypes := map[string]int{}
	c.Lines("/etc/fstab", func(n int, l string) {
		if fs := strings.Fields(l); len(fs) >= 3 && !isComment(l) {
			fstabTypes[fs[2]] = n
			if strings.HasPrefix(fs[2], "fuse.") {
				fstabTypes[strings.TrimPrefix(fs[2], "fuse.")] = n
			}
		}
	})
	wsl := c.isWSL()
	seen := map[string]bool{}
	for _, pat := range []string{"/sbin/mount.*", "/usr/sbin/mount.*", "/usr/local/sbin/mount.*", "/bin/mount.*", "/usr/bin/mount.*"} {
		for _, p := range c.globAll(pat) {
			r, err := c.FS.Resolve(p)
			if err != nil || seen[r] {
				continue
			}
			seen[r] = true
			if wsl && r == "/init" {
				continue // WSL's own helpers (mount.drvfs) are links to its init
			}
			fi := c.File(p)
			if fi.PkgStatus == model.PkgVerified || fi.PkgStatus == model.PkgOwned {
				continue
			}
			typ := strings.TrimPrefix(path.Base(p), "mount.")
			f := model.Finding{Check: "boot", Technique: "T1037", Path: p, Entry: path.Base(p), Title: "mount helper for " + typ + " filesystems", File: fi}
			c.ScoreFile(&f, fi, true)
			if fi.PkgStatus == model.PkgUnowned {
				f.Raise(model.Medium, "mount runs this as root for every "+typ+" mount; no package ships it")
				if n, ok := fstabTypes[typ]; ok {
					f.Raise(model.High, "/etc/fstab line "+strconv.Itoa(n)+" mounts a "+typ+" filesystem, so this runs as root at every boot")
				}
			}
			c.ScanScript(&f, p)
			out = append(out, f)
		}
	}
	out = append(out, c.tmpfiles()...)
	return out
}

// Paths whose content decides what runs: writing them at boot re-creates
// persistence that was removed.
var sensitiveTargets = []string{"/etc/cron", "/var/spool/cron", "/etc/systemd", "/usr/lib/systemd", "/lib/systemd", "/etc/profile", "/etc/bash",
	"/etc/environment", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/pam.d",
	"/etc/ssh", "/root/", "/etc/rc.local", "/etc/init.d", "/etc/update-motd.d", "/etc/modules", "/etc/modprobe.d", "/etc/udev",
	"/proc/sys/kernel/core_pattern", "/proc/sys/kernel/modprobe", "/proc/sys/fs/binfmt_misc", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"}

func sensitiveTarget(p string) bool {
	if strings.Contains(p, "/.ssh/") || strings.HasSuffix(p, "/.ssh") || strings.Contains(p, "/.bashrc") || strings.Contains(p, "/.profile") {
		return true
	}
	for _, s := range sensitiveTargets {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// tmpfiles: systemd-tmpfiles runs as root at every boot and can write file
// content (f, F, w), create symlinks (L) and copy trees (C).
func (c *Context) tmpfiles() []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, pat := range []string{"/etc/tmpfiles.d/*.conf", "/run/tmpfiles.d/*.conf", "/usr/local/lib/tmpfiles.d/*.conf", "/usr/lib/tmpfiles.d/*.conf", "/lib/tmpfiles.d/*.conf"} {
		for _, p := range c.globAll(pat) {
			r, err := c.FS.Resolve(p)
			if err != nil || seen[r] {
				continue
			}
			seen[r] = true
			fi := c.File(p)
			if fi.PkgStatus == model.PkgVerified {
				continue
			}
			c.Lines(p, func(n int, l string) {
				if isComment(l) {
					return
				}
				fs := strings.Fields(l)
				if len(fs) < 2 {
					return
				}
				credential := strings.Contains(fs[0], "^") // the argument names a system credential
				typ := strings.TrimRight(fs[0], "!-=~^")
				arg := ""
				if len(fs) >= 7 && fs[6] != "-" {
					arg = strings.Join(fs[6:], " ")
				}
				var what string
				switch typ {
				case "f", "f+", "F", "w", "w+":
					if arg == "" {
						return
					}
					what = "writes content to " + fs[1]
				case "L", "L+":
					if arg == "" {
						return // links to /usr/share/factory: the vendor default
					}
					what = "links " + fs[1] + " to " + arg
				case "C", "C+":
					if arg == "" {
						return // copies from /usr/share/factory: the vendor default
					}
					what = "copies " + arg + " to " + fs[1]
				default:
					return
				}
				f := model.Finding{Check: "boot", Technique: "T1037", Path: p, Line: n, Entry: clip(strings.TrimSpace(l), 400),
					Title: "tmpfiles.d line " + what, File: fi}
				c.ScoreFile(&f, fi, true)
				if credential {
					f.Reasons = append(f.Reasons, "content comes from the system credential "+arg+" (set by the VM or container manager)")
					out = append(out, f)
					return
				}
				// Package-shipped files were skipped above; without a package
				// database only files outside vendor directories are scored.
				unverified := fi.PkgStatus == model.PkgUnowned || fi.PkgStatus == model.PkgUnknown && !vendorPath(p)
				if fi.PkgStatus == model.PkgUnowned {
					f.Raise(model.Low, "systemd-tmpfiles does this as root at every boot; the file is not shipped by any package")
				}
				if sensitiveTarget(fs[1]) {
					why := fs[1] + " decides what runs on this system; rewriting it at every boot restores removed persistence"
					if unverified {
						f.Raise(model.Medium, why)
					} else {
						f.Reasons = append(f.Reasons, why)
					}
				}
				switch typ {
				case "L", "L+", "C", "C+":
					if strings.HasPrefix(arg, "/") {
						src := c.File(arg)
						if src.Exists {
							f.Targets = append(f.Targets, src)
							c.ScoreFile(&f, src, true)
							c.ScanScript(&f, arg)
						}
					}
				default:
					for _, h := range heur.Text(arg) {
						f.Raise(h.Severity, h.Reason)
					}
					for _, q := range heur.Paths(arg) {
						if t := c.File(q); t.Exists {
							f.Targets = append(f.Targets, t)
							c.ScoreFile(&f, t, true)
						}
					}
				}
				out = append(out, f)
			})
		}
	}
	return out
}
