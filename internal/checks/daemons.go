package checks

import (
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// Long-running daemons that can be told to run a program: on a network
// connection, an SNMP query, a log line, an audit event, a ban, a share
// connect or a delivered mail. Each runs the program as root (or as the
// daemon's user) with no unit or cron entry of its own.
var daemonConfigs = []configSpec{
	{tech: "T1546", files: []string{"/etc/hosts.allow", "/etc/hosts.deny"}, rules: []directive{
		d(`(?i):\s*(spawn|twist)\s+(?P<cmd>[^:]+)`, "TCP wrappers rule runs a command", model.Medium,
			"tcp_wrappers runs this as root for every matching connection to a wrapped service"),
	}},
	{tech: "T1546", files: []string{"/etc/snmp/snmpd.conf", "/etc/snmp/snmpd.conf.d/*", "/etc/snmpd.conf", "/usr/share/snmp/snmpd.conf", "/etc/snmp/snmpd.local.conf"}, rules: []directive{
		d(`^(extend|extendfix|exec|execfix|sh|pass|pass_persist)\b[^/]*(?P<cmd>/.*)$`, "snmpd runs a command", model.Medium,
			"snmpd runs this as root whenever an SNMP client reads the matching OID"),
	}},
	{tech: "T1546", files: []string{"/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf"}, rules: []directive{
		d(`binary\s*=\s*"(?P<cmd>[^"]+)"`, "rsyslog omprog action runs a program", model.Medium,
			"rsyslog starts this program as root and feeds it log messages"),
		d(`^\S+\s+\^(?P<cmd>/\S+)`, "rsyslog legacy program action", model.Medium,
			"rsyslog runs this program as root for every matching log line"),
		d(`(?i)(module\s*\(\s*load\s*=\s*"omprog"|\$ModLoad\s+omprog)`, "rsyslog loads omprog", model.Low,
			"omprog lets rsyslog run programs; confirm what uses it"),
	}},
	{tech: "T1546", files: []string{"/etc/syslog-ng/syslog-ng.conf", "/etc/syslog-ng/conf.d/*.conf"}, rules: []directive{
		d(`\bprogram\s*\(\s*["'](?P<cmd>[^"']+)`, "syslog-ng program destination", model.Medium,
			"syslog-ng starts this program as root and feeds it log messages"),
	}},
	{tech: "T1546", files: []string{"/etc/fail2ban/action.d/*.local", "/etc/fail2ban/action.d/*.conf", "/etc/fail2ban/jail.local", "/etc/fail2ban/jail.d/*"}, rules: []directive{
		d(`^(actionban|actionunban|actionstart|actionstop|actioncheck|actionflush|actionrepair)\s*=\s*(?P<cmd>\S.*)$`, "fail2ban action runs a command", model.Low,
			"fail2ban runs this as root when it bans or unbans an address, and at every start"),
	}},
	{tech: "T1546", files: []string{"/etc/samba/smb.conf", "/etc/samba/smb.conf.d/*", "/etc/smb.conf"}, comments: "#;", rules: []directive{
		d(`(?i)^(root preexec|root postexec|preexec|postexec|exec|magic script|add user script|delete user script|add group script|add machine script|add user to group script|check password script|message command|print command|dfree command|panic action|usershare add)\s*=\s*(?P<cmd>.+)$`,
			"Samba runs a command", model.Low, "smbd runs this command, as root for root preexec/postexec and the user scripts"),
	}},
	{tech: "T1546", files: []string{"/etc/postfix/master.cf"}, rules: []directive{
		d(`\bargv=(?P<cmd>\S.*)$`, "Postfix pipe service runs a program", model.Low, "Postfix runs this program for mail routed to the service"),
	}},
	{tech: "T1546", files: []string{"/etc/postfix/main.cf"}, rules: []directive{
		d(`^(mailbox_command|luser_relay_command)\s*=\s*(?P<cmd>\S.*)$`, "Postfix delivers mail through a command", model.Low, "Postfix runs this program for every delivered mail"),
	}},
	{tech: "T1546", files: []string{"/etc/aliases", "/etc/mail/aliases"}, rules: []directive{
		d(`^[^:]+:.*?"?\|\s*(?P<cmd>[^",]+)`, "mail alias pipes to a command", model.Medium,
			"mail sent to this alias runs the command (as the mail system's user or root)"),
	}},
	{tech: "T1546", userFiles: []string{".forward"}, rules: []directive{
		d(`"?\|\s*(?P<cmd>[^",]+)`, "~/.forward pipes mail to a command", model.Medium, "every mail delivered to this user runs the command as that user"),
	}},
	{tech: "T1546", userFiles: []string{".procmailrc"}, rules: []directive{
		d(`^\|\s*(?P<cmd>.+)$`, "procmail recipe pipes mail to a command", model.Low, "matching mail runs the command as this user"),
	}},
	{tech: "T1548", files: []string{"/etc/exports", "/etc/exports.d/*.exports"}, rules: []directive{
		{re: regexp.MustCompile(`^(?P<cmd>/\S*)\s.*\bno_root_squash\b`), title: "NFS export without root squashing", sev: model.Medium,
			why: "remote root can write root-owned files here, including setuid programs", noCmd: true},
	}},
}

// Daemons covers network and system daemons that run programs: inetd and
// xinetd services, TCP wrappers, snmpd, rsyslog, syslog-ng, auditd plugins,
// fail2ban, Samba, Postfix, mail aliases and NFS exports.
func Daemons(c *Context) []model.Finding {
	out := c.configs("daemons", daemonConfigs)
	out = append(out, c.inetd()...)
	out = append(out, c.xinetd()...)
	out = append(out, c.auditPlugins()...)
	return Finish(out)
}

var shellNames = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true, "fish": true, "ash": true, "busybox": true}

// inetd.conf: service socktype proto wait user server args.
func (c *Context) inetd() []model.Finding {
	var out []model.Finding
	for _, p := range append([]string{"/etc/inetd.conf"}, c.globAll("/etc/inetd.d/*")...) {
		fi := c.File(p)
		if !fi.Exists {
			continue
		}
		c.LogicalLines(p, func(n int, l string) {
			if isComment(l) {
				return
			}
			fs := strings.Fields(l)
			if len(fs) < 6 {
				return
			}
			server := strings.Join(fs[5:], " ")
			f := model.Finding{Check: "daemons", Technique: "T1543", Path: p, Line: n, Entry: clip(strings.TrimSpace(l), 400),
				Title: "inetd service " + fs[0] + " runs " + fs[5], File: fi}
			c.ScoreFile(&f, fi, true)
			if fi.PkgStatus != model.PkgVerified {
				f.Raise(model.Low, "inetd starts this program as "+fs[4]+" for every connection to "+fs[0])
			}
			if shellNames[path.Base(fs[5])] || len(fs) > 6 && shellNames[path.Base(fs[6])] {
				f.Raise(model.Critical, "the service hands a shell to anyone who connects (bind shell)")
			}
			// Field 6 may be "internal" or the program; the program's own name repeats as argv[0].
			if fs[5] != "internal" {
				c.Command(&f, server, fs[4] == "root")
			}
			out = append(out, f)
		})
	}
	return out
}

var xinetdKV = regexp.MustCompile(`^\s*(\w+)\s*[+-]?=\s*(.*)$`)

func (c *Context) xinetd() []model.Finding {
	var out []model.Finding
	for _, p := range append([]string{"/etc/xinetd.conf"}, c.globAll("/etc/xinetd.d/*")...) {
		st, err := c.FS.Stat(p)
		if err != nil || st.IsDir() || ignoredName(path.Base(p)) {
			continue
		}
		fi := c.File(p)
		var name, server, args, user string
		disabled := false
		start := 0
		flush := func() {
			if server != "" && !disabled {
				f := model.Finding{Check: "daemons", Technique: "T1543", Path: p, Line: start, Entry: name + " " + server + " " + args,
					Title: "xinetd service " + name + " runs " + server, File: fi}
				c.ScoreFile(&f, fi, true)
				if fi.PkgStatus != model.PkgVerified {
					f.Raise(model.Low, "xinetd starts this program for every connection to "+name)
				}
				if shellNames[path.Base(server)] {
					f.Raise(model.Critical, "the service hands a shell to anyone who connects (bind shell)")
				}
				c.Command(&f, strings.TrimSpace(server+" "+args), user == "" || user == "root")
				out = append(out, f)
			}
			name, server, args, user, disabled = "", "", "", "", false
		}
		c.Lines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "service ") {
				flush()
				name, start = strings.TrimSpace(strings.TrimPrefix(t, "service ")), n
				return
			}
			if t == "}" {
				flush()
				return
			}
			if m := xinetdKV.FindStringSubmatch(t); m != nil {
				v := strings.TrimSpace(m[2])
				switch strings.ToLower(m[1]) {
				case "server":
					server = v
				case "server_args":
					args = v
				case "user":
					user = v
				case "disable":
					disabled = strings.EqualFold(v, "yes")
				}
			}
		})
		flush()
	}
	return out
}

// auditd (and the older audispd) start every active plugin as root and feed
// it the audit event stream.
func (c *Context) auditPlugins() []model.Finding {
	var out []model.Finding
	for _, p := range append(c.globAll("/etc/audit/plugins.d/*.conf"), c.globAll("/etc/audisp/plugins.d/*.conf")...) {
		kv := map[string]string{}
		line := map[string]int{}
		c.Lines(p, func(n int, l string) {
			if isComment(l) {
				return
			}
			k, v, ok := strings.Cut(l, "=")
			if ok {
				k = strings.ToLower(strings.TrimSpace(k))
				kv[k], line[k] = strings.TrimSpace(v), n
			}
		})
		if !strings.EqualFold(kv["active"], "yes") || kv["path"] == "" || kv["type"] == "builtin" {
			continue
		}
		fi := c.File(p)
		cmd := strings.TrimSpace(kv["path"] + " " + kv["args"])
		f := model.Finding{Check: "daemons", Technique: "T1546", Path: p, Line: line["path"], Entry: cmd,
			Title: "active auditd plugin " + path.Base(kv["path"]), File: fi}
		c.ScoreFile(&f, fi, true)
		if fi.PkgStatus == model.PkgUnowned {
			f.Raise(model.Medium, "auditd starts this program as root at boot; the plugin file is not shipped by any package")
		}
		c.Command(&f, cmd, true)
		out = append(out, f)
	}
	return out
}
