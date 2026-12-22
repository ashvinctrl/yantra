package checks

import (
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// Event hooks: directories whose programs root runs when something happens
// (a lease renews, a kernel is installed, the lid closes, a user is added,
// certificates are refreshed, a desktop session starts...). Each is a place
// to hide a program that runs as root without a unit, cron line or rc file.
var hookSpecs = []hookSpec{
	{tech: "T1546", title: "ACPI handler script", paths: []string{"/etc/acpi"}, suffix: ".sh", unowned: model.Low},
	{tech: "T1546", title: "adduser/deluser hook (runs as root after every account change)",
		paths: []string{"/usr/local/sbin/adduser.local", "/usr/local/sbin/deluser.local"}, file: true, unowned: model.Low},
	{tech: "T1546", title: "CA certificate update hook", paths: []string{"/etc/ca-certificates/update.d"}, execOnly: true, unowned: model.Low},
	{tech: "T1546", title: "CUPS backend (runs as root when a job prints)",
		paths: []string{"/usr/lib/cups/backend", "/usr/libexec/cups/backend", "/usr/lib64/cups/backend"}, unowned: model.Medium},
	{tech: "T1546", title: "DHCP client hook (runs as root on every lease change)",
		paths: []string{"/etc/dhcp/dhclient-exit-hooks.d", "/etc/dhcp/dhclient-enter-hooks.d", "/etc/dhcp3/dhclient-exit-hooks.d"}, unowned: model.Low},
	{tech: "T1546", title: "DHCP client hook (runs as root on every lease change)",
		paths: []string{"/etc/dhcp/dhclient-exit-hooks", "/etc/dhcp/dhclient-enter-hooks", "/etc/dhcpcd.exit-hook", "/etc/dhcpcd.enter-hook"},
		file:  true, unowned: model.Low},
	{tech: "T1546", title: "dhcpcd hook (runs as root on every lease change)",
		paths: []string{"/usr/lib/dhcpcd/dhcpcd-hooks", "/lib/dhcpcd/dhcpcd-hooks", "/usr/libexec/dhcpcd-hooks", "/usr/share/dhcpcd/hooks"}, unowned: model.Medium},
	{tech: "T1546", title: "ifupdown hook (runs as root when an interface changes state)",
		paths:    []string{"/etc/network/if-up.d", "/etc/network/if-down.d", "/etc/network/if-pre-up.d", "/etc/network/if-post-down.d"},
		execOnly: true, unowned: model.Low},
	{tech: "T1546", title: "networkd-dispatcher hook (runs as root on network state changes)",
		paths: []string{"/etc/networkd-dispatcher/*.d", "/usr/lib/networkd-dispatcher/*.d"}, execOnly: true, unowned: model.Low},
	{tech: "T1546", title: "kernel install hook (runs as root when a kernel is installed or removed)",
		paths: []string{"/etc/kernel/install.d", "/usr/lib/kernel/install.d"}, suffix: ".install", unowned: model.Low},
	{tech: "T1546", title: "kernel package hook (runs as root when a kernel is installed or removed)",
		paths:    []string{"/etc/kernel/postinst.d", "/etc/kernel/preinst.d", "/etc/kernel/prerm.d", "/etc/kernel/postrm.d", "/etc/kernel/header_postinst.d"},
		execOnly: true, unowned: model.Low},
	{tech: "T1546", title: "systemd sleep hook (runs as root at every suspend and resume)",
		paths: []string{"/usr/lib/systemd/system-sleep", "/lib/systemd/system-sleep", "/etc/systemd/system-sleep"}, execOnly: true, unowned: model.Medium},
	{tech: "T1546", title: "systemd shutdown hook (runs as root at every shutdown)",
		paths: []string{"/usr/lib/systemd/system-shutdown", "/lib/systemd/system-shutdown"}, execOnly: true, unowned: model.Medium},
	{tech: "T1543.002", title: "systemd environment generator (runs at every service manager start)",
		paths: []string{"/usr/lib/systemd/user-environment-generators", "/etc/systemd/user-environment-generators",
			"/usr/local/lib/systemd/user-environment-generators", "/usr/lib/systemd/system-environment-generators",
			"/etc/systemd/system-environment-generators", "/usr/local/lib/systemd/system-environment-generators"},
		unowned: model.Medium},
	{tech: "T1037", title: "X session script (sourced at every graphical login)",
		paths: []string{"/etc/X11/Xsession.d", "/etc/X11/xinit/xinitrc.d"}, unowned: model.Low},
	{tech: "T1037", title: "display manager login hook (runs as root at every graphical login)",
		paths: []string{"/etc/gdm3/PostLogin", "/etc/gdm3/PreSession", "/etc/gdm3/PostSession", "/etc/gdm3/Init",
			"/etc/gdm/PostLogin", "/etc/gdm/PreSession", "/etc/gdm/PostSession", "/etc/gdm/Init"}, unowned: model.Low},
	{tech: "T1037", title: "X session startup script",
		paths: []string{"/etc/X11/Xsession", "/etc/X11/xinit/xinitrc", "/etc/gdm3/Xsession", "/etc/gdm/Xsession", "/etc/lightdm/Xsession",
			"/usr/share/sddm/scripts/Xsession", "/usr/share/sddm/scripts/Xsetup", "/usr/share/sddm/scripts/Xstop", "/etc/sddm/Xsession"},
		file: true, unowned: model.Low},
	{tech: "T1037", title: "dracut module (runs as root inside the initramfs at every boot)",
		paths: []string{"/usr/lib/dracut/modules.d", "/etc/dracut/modules.d"}, recurse: true, unowned: model.Medium},
	{tech: "T1037", title: "initramfs-tools hook or boot script",
		paths:   []string{"/etc/initramfs-tools/hooks", "/etc/initramfs-tools/scripts", "/usr/share/initramfs-tools/hooks", "/usr/share/initramfs-tools/scripts"},
		recurse: true, unowned: model.Low},
	{tech: "T1546", title: "needrestart hook (runs as root after package upgrades)", paths: []string{"/etc/needrestart/hook.d"}, execOnly: true, unowned: model.Low},
	{tech: "T1037", title: "GRUB config script (runs as root on every update-grub)", paths: []string{"/etc/grub.d"}, execOnly: true, unowned: model.Low},
}

var hookConfigs = []configSpec{
	{tech: "T1546", files: []string{"/etc/acpi/events/*"}, rules: []directive{
		d(`^action\s*=\s*(?P<cmd>.+)$`, "ACPI event runs a command", model.Low, "acpid runs this as root when the event fires (power button, lid, AC adapter)"),
	}},
	{tech: "T1546", files: []string{"/etc/network/interfaces", "/etc/network/interfaces.d/*"}, rules: []directive{
		d(`^(pre-up|up|post-up|down|pre-down|post-down)\s+(?P<cmd>.+)$`, "interface definition runs a command", model.Low,
			"ifupdown runs this as root whenever the interface goes up or down"),
	}},
	{tech: "T1037", files: []string{"/etc/lightdm/lightdm.conf", "/etc/lightdm/lightdm.conf.d/*.conf", "/usr/share/lightdm/lightdm.conf.d/*.conf"}, rules: []directive{
		d(`^(session-setup-script|session-cleanup-script|display-setup-script|display-stopped-script|greeter-setup-script)\s*=\s*(?P<cmd>.+)$`,
			"LightDM runs a script", model.Low, "LightDM runs this as root around every graphical login"),
	}},
	// needrestart reads its configuration as Perl, as root, after every apt run.
	{tech: "T1546", files: []string{"/etc/needrestart/needrestart.conf", "/etc/needrestart/conf.d/*.conf"}, rules: []directive{
		d("(\\bsystem\\s*\\(|\\bexec\\s*\\(|\\bqx\\s*[({/]|`|\\bopen\\s*\\([^)]*\\|)(?P<cmd>.*)", "needrestart config runs a command", model.Medium,
			"needrestart evaluates this file as Perl, as root, after every package upgrade"),
	}},
}

// Hooks covers event hook directories and the configuration keys that run
// commands on system events.
func Hooks(c *Context) []model.Finding {
	out := c.hooks("hooks", hookSpecs)
	out = append(out, c.configs("hooks", hookConfigs)...)
	out = append(out, c.logrotate()...)
	return Finish(out)
}

// logrotate scripts (postrotate ... endscript and friends) run as root at
// every rotation, which is daily on most systems.
func (c *Context) logrotate() []model.Finding {
	var out []model.Finding
	files := append([]string{"/etc/logrotate.conf"}, c.globAll("/etc/logrotate.d/*")...)
	for _, p := range files {
		if ignoredName(p) {
			continue
		}
		st, err := c.FS.Stat(p)
		if err != nil || st.IsDir() {
			continue
		}
		fi := c.File(p)
		if fi.PkgStatus == model.PkgVerified {
			continue
		}
		var cur *model.Finding
		var body []string
		c.Lines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			if cur == nil {
				switch t {
				case "prerotate", "postrotate", "firstaction", "lastaction", "preremove":
					cur = &model.Finding{Check: "hooks", Technique: "T1546", Path: p, Line: n,
						Title: "logrotate " + t + " script (runs as root at every rotation)", File: fi}
					body = nil
				}
				return
			}
			if t == "endscript" {
				cur.Entry = clip(strings.Join(body, "; "), 400)
				c.ScoreFile(cur, fi, true)
				if fi.PkgStatus == model.PkgUnowned {
					cur.Raise(model.Low, "logrotate file not shipped by any package")
				}
				for _, b := range body {
					var tmp model.Finding
					c.command(&tmp, b, true, true)
					for _, r := range tmp.Reasons {
						cur.Raise(tmp.Severity, r)
					}
					cur.Targets = append(cur.Targets, tmp.Targets...)
				}
				out = append(out, *cur)
				cur = nil
				return
			}
			if t != "" && !strings.HasPrefix(t, "#") {
				body = append(body, t)
			}
		})
	}
	return out
}
