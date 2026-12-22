package checks

import "github.com/ashvinctrl/yantra/internal/model"

// Check is one family of persistence locations.
type Check struct {
	Name        string
	Description string
	LiveOnly    bool
	Slow        bool
	Run         func(*Context) []model.Finding
}

// All lists the checks in the order they run and print.
var All = []Check{
	{Name: "cron", Description: "crontabs, cron.d, anacron and cron.{hourly,daily,weekly,monthly}", Run: Cron},
	{Name: "systemd", Description: "enabled units, admin and unpackaged units, drop-ins, timers, paths, sockets, generators", Run: Systemd},
	{Name: "shell", Description: "system and per-user shell startup files, /etc/environment", Run: Shell},
	{Name: "ssh", Description: "authorized_keys, sshd command settings and options, sshrc and ~/.ssh/rc, ssh client commands", Run: SSH},
	{Name: "accounts", Description: "UID 0 and passwordless accounts, system accounts that can log in, privileged groups", Run: Accounts},
	{Name: "sudo", Description: "sudo rules and defaults, sudoers.d and includes, sudo.conf plugins", Run: Sudo},
	{Name: "pam", Description: "PAM modules and pam_exec programs", Run: PAM},
	{Name: "nss", Description: "name service modules loaded through nsswitch.conf", Run: NSS},
	{Name: "linker", Description: "ld.so.preload, library search paths, glibc-hwcaps overrides", Run: Linker},
	{Name: "kmod", Description: "modules loaded at boot, modprobe hooks, loaded modules missing from disk", Run: KernelModules},
	{Name: "kernel", Description: "core_pattern, modprobe and hotplug helpers, binfmt_misc interpreters, pinned BPF objects", Run: Kernel},
	{Name: "udev", Description: "udev rules that run programs", Run: Udev},
	{Name: "boot", Description: "rc.local, init.d, motd, NetworkManager dispatcher, kernel command line, mount helpers, tmpfiles.d", Run: Boot},
	{Name: "hooks", Description: "event hooks: ACPI, DHCP, ifupdown, kernel install, sleep/shutdown, X sessions, initramfs, logrotate and more", Run: Hooks},
	{Name: "daemons", Description: "inetd/xinetd, TCP wrappers, snmpd, rsyslog, syslog-ng, auditd plugins, fail2ban, Samba, mail, NFS exports", Run: Daemons},
	{Name: "dbus", Description: "D-Bus activatable services and system bus policies", Run: DBus},
	{Name: "polkit", Description: "polkit rules and local authority grants", Run: Polkit},
	{Name: "autostart", Description: "XDG desktop autostart entries", Run: Autostart},
	{Name: "apps", Description: "git, vim, tmux, screen, gdb and readline startup commands, bash completion, /etc/skel, git hooks", Run: Apps},
	{Name: "python", Description: "Python .pth files and sitecustomize/usercustomize modules", Run: Python},
	{Name: "at", Description: "pending at jobs", Run: At},
	{Name: "pkghooks", Description: "apt, dpkg, pacman, dnf, yum and apk hooks and plugins", Run: PackageHooks},
	{Name: "containers", Description: "Docker containers that restart on their own, Podman quadlets", Run: Containers},
	{Name: "webshell", Description: "server-side scripts in web roots that run commands from the request", Slow: true, Run: WebShells},
	{Name: "binaries", Description: "system programs, core libraries and alternatives checked against the package database", Slow: true, Run: Binaries},
	{Name: "privfiles", Description: "setuid/setgid files and file capabilities (walks the filesystem)", Slow: true, Run: PrivFiles},
	{Name: "process", Description: "running processes from deleted, memfd or temp files, LD_PRELOAD, injected libraries", LiveOnly: true, Run: Processes},
}
