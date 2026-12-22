package checks

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

type sshdConfig struct {
	authorizedKeysFiles []string
	settings            []sshdSetting // every line that matters, global or in Match
}

type sshdSetting struct {
	file    string
	line    int
	key     string
	value   string
	inMatch bool
}

// loadSshd reads sshd_config and its Include files the way sshd does: the
// first value of a keyword wins, Include is expanded in place, and anything
// after a Match line only applies to matching connections.
func (c *Context) loadSshd() *sshdConfig {
	cfg := &sshdConfig{}
	seen := map[string]bool{}
	var akf []string
	var read func(p string, inMatch bool, depth int) bool
	read = func(p string, inMatch bool, depth int) bool {
		if depth > 8 || seen[p] {
			return inMatch
		}
		seen[p] = true
		c.Lines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			if t == "" || t[0] == '#' {
				return
			}
			key, val := splitKV(t)
			k := strings.ToLower(key)
			switch k {
			case "include":
				for _, pat := range strings.Fields(val) {
					if !strings.HasPrefix(pat, "/") {
						pat = path.Join("/etc/ssh", pat)
					}
					for _, m := range c.glob(pat) {
						inMatch = read(m, inMatch, depth+1)
					}
				}
				return
			case "match":
				inMatch = true
			}
			cfg.settings = append(cfg.settings, sshdSetting{p, n, key, val, inMatch})
			if k == "authorizedkeysfile" && !inMatch && akf == nil {
				akf = strings.Fields(val)
			}
		})
		return inMatch
	}
	read("/etc/ssh/sshd_config", false, 0)
	switch {
	case akf == nil:
		akf = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"} // OpenSSH default
	case len(akf) == 1 && strings.EqualFold(akf[0], "none"):
		akf = nil
	}
	cfg.authorizedKeysFiles = akf
	return cfg
}

func splitKV(t string) (string, string) {
	i := strings.IndexAny(t, " \t=")
	if i < 0 {
		return t, ""
	}
	k := t[:i]
	v := strings.TrimLeft(t[i:], " \t=")
	return k, strings.TrimSpace(v)
}

// glob expands a single-level pattern such as /etc/ssh/sshd_config.d/*.conf.
func (c *Context) glob(pat string) []string {
	dir, base := path.Split(pat)
	if !strings.ContainsAny(base, "*?[") {
		if c.FS.Exists(pat) {
			return []string{pat}
		}
		return nil
	}
	var out []string
	for _, e := range c.FS.Files(dir) {
		if ok, _ := path.Match(base, e.Name); ok {
			out = append(out, e.Path)
		}
	}
	return out
}

// SSH covers authorized_keys for every account and sshd settings that run
// commands or hand out access.
func SSH(c *Context) []model.Finding {
	var out []model.Finding
	cfg := c.loadSshd()
	for _, s := range cfg.settings {
		k := strings.ToLower(s.key)
		f := model.Finding{Check: "ssh", Technique: "T1098.004", Path: s.file, Line: s.line,
			Entry: s.key + " " + s.value}
		switch k {
		case "authorizedkeyscommand", "authorizedprincipalscommand":
			f.Title = "sshd runs a command to look up keys"
			f.Raise(model.Medium, s.key+" lets a program decide which keys can log in")
			c.Command(&f, s.value, true)
		case "forcecommand":
			f.Title = "sshd forces a command"
			c.Command(&f, s.value, false)
		case "permitemptypasswords":
			if !strings.EqualFold(s.value, "yes") {
				continue
			}
			f.Title = "sshd allows empty passwords"
			f.Raise(model.High, "accounts without a password can log in over SSH")
		case "permitrootlogin":
			if !strings.EqualFold(s.value, "yes") {
				continue
			}
			f.Title = "sshd allows root password login"
			f.Raise(model.Low, "PermitRootLogin yes allows root to log in with a password")
		case "authorizedkeysfile", "authorizedprincipalsfile", "trustedusercakeys":
			f.Title = "sshd key source " + s.key
		default:
			continue
		}
		if s.inMatch {
			f.Reasons = append(f.Reasons, "set inside a Match block")
		}
		out = append(out, f)
	}

	for _, u := range c.Users {
		home := path.Clean(u.Home)
		for _, tmpl := range cfg.authorizedKeysFiles {
			p := expandSSHPath(tmpl, home, u.Name)
			if p == "" {
				continue
			}
			if st, err := c.FS.Stat(p); err != nil || st.IsDir() {
				continue
			}
			out = append(out, c.authorizedKeys(p, u)...)
		}
	}
	out = append(out, c.sshExtras()...)
	// De-duplicate users sharing a home (same file found twice).
	return Finish(dedupe(out))
}

var sshClientConfigs = []configSpec{
	{tech: "T1546", files: []string{"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*.conf"}, userFiles: []string{".ssh/config"}, user: true, rules: []directive{
		d(`(?i)^LocalCommand\s*[= ]\s*(?P<cmd>.+)$`, "ssh client runs a local command after connecting", model.Low,
			"runs on this machine after every connection when PermitLocalCommand is on"),
		d(`(?i)^KnownHostsCommand\s*[= ]\s*(?P<cmd>.+)$`, "ssh client runs a command to look up host keys", model.Low, "runs before every connection"),
		d(`(?i)^Match\b.*\bexec\s+"(?P<cmd>[^"]+)"`, "ssh client Match exec", model.Low, "runs before every connection to decide whether the block applies"),
		d(`(?i)^ProxyCommand\s*[= ]\s*(?P<cmd>.+)$`, "ssh client proxy command", model.Info, ""),
		d(`(?i)^PermitLocalCommand\s*[= ]\s*yes\b`, "ssh client allows LocalCommand", model.Info, ""),
	}},
}

// sshExtras covers the per-login rc scripts sshd runs, client-side commands
// in ssh_config, and sshd options passed on the command line from the
// service's environment file, which sshd_config audits never see.
func (c *Context) sshExtras() []model.Finding {
	var out []model.Finding
	rc := func(p, who string, root bool) {
		st, err := c.FS.Stat(p)
		if err != nil || st.IsDir() {
			return
		}
		fi := c.File(p)
		f := model.Finding{Check: "ssh", Technique: "T1546", Path: p, Entry: path.Base(p),
			Title: "sshd login script for " + who, File: fi}
		c.ScoreFile(&f, fi, root)
		if fi.PkgStatus != model.PkgVerified {
			f.Raise(model.Low, "sshd runs this at every SSH login, before the user's shell; rarely used legitimately")
			c.CommandLines(&f, p, root)
		}
		out = append(out, f)
	}
	rc("/etc/ssh/sshrc", "all users", false)
	for _, u := range c.Homes() {
		rc(path.Join(u.Home, ".ssh/rc"), u.Name, u.UID == 0)
	}
	out = append(out, c.configs("ssh", sshClientConfigs)...)
	for _, p := range []string{"/etc/default/ssh", "/etc/default/sshd", "/etc/sysconfig/sshd", "/etc/conf.d/sshd"} {
		fi := c.File(p)
		if !fi.Exists {
			continue
		}
		c.Lines(p, func(n int, l string) {
			t := strings.TrimSpace(l)
			k, v, ok := strings.Cut(t, "=")
			if !ok || isComment(t) || (k != "SSHD_OPTS" && k != "OPTIONS" && k != "SSHD_OPTIONS") {
				return
			}
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if v == "" {
				return
			}
			f := model.Finding{Check: "ssh", Technique: "T1098.004", Path: p, Line: n, Entry: t,
				Title: "sshd command-line options from " + p, File: fi}
			if strings.Contains(v, "-o") || strings.Contains(v, "-f") {
				f.Raise(model.Medium, "sshd settings passed on the command line override sshd_config and are missed by config audits")
			} else {
				f.Reasons = append(f.Reasons, "extra sshd options")
			}
			for _, h := range heur.Text(v) {
				f.Raise(h.Severity, h.Reason)
			}
			out = append(out, f)
		})
	}
	return out
}

func expandSSHPath(tmpl, home, user string) string {
	var b strings.Builder
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '%' && i+1 < len(tmpl) {
			i++
			switch tmpl[i] {
			case 'h':
				b.WriteString(home)
			case 'u':
				b.WriteString(user)
			case '%':
				b.WriteByte('%')
			default:
				return "" // %U, %i... cannot be resolved offline
			}
			continue
		}
		b.WriteByte(tmpl[i])
	}
	p := b.String()
	if strings.HasPrefix(p, "~/") {
		p = path.Join(home, p[2:])
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(home, p)
	}
	return path.Clean(p)
}

func (c *Context) authorizedKeys(p string, u User) []model.Finding {
	var out []model.Finding
	fi := c.File(p)
	c.Lines(p, func(n int, l string) {
		if isComment(l) {
			return
		}
		opts, ktype, blob, comment, ok := parseAuthorizedKey(strings.TrimSpace(l))
		f := model.Finding{Check: "ssh", Technique: "T1098.004", Path: p, Line: n, File: fi}
		if !ok {
			f.Entry = l
			f.Title = "unparseable line in authorized keys for " + u.Name
			f.Raise(model.Low, "line is not a valid key; sshd ignores it, but it may hide data")
			out = append(out, f)
			return
		}
		fp := fingerprint(blob)
		f.Entry = strings.TrimSpace(ktype + " " + fp + " " + comment)
		f.Title = fmt.Sprintf("SSH key for %s (%s %s)", u.Name, ktype, fp)
		if strings.HasSuffix(p, "authorized_keys2") {
			f.Raise(model.Medium, "key is in authorized_keys2, a legacy file few people check")
		}
		if u.UID == 0 {
			f.Reasons = append(f.Reasons, "grants root login")
		}
		if !c.rootOwned(fi.UID) && fi.UID != u.UID {
			f.Raise(model.Medium, fmt.Sprintf("file owned by uid %d, not by %s", fi.UID, u.Name))
		}
		if strings.HasSuffix(u.Shell, "nologin") || strings.HasSuffix(u.Shell, "/false") {
			f.Raise(model.Low, "account has no login shell ("+u.Shell+"); key works only for forwarding or a forced command")
		}
		if opts != "" {
			f.Entry = opts + " " + f.Entry
			if cmd := optionValue(opts, "command"); cmd != "" {
				f.Raise(model.Medium, "key runs a forced command at login: "+cmd)
				c.Command(&f, cmd, u.UID == 0)
			}
			if strings.Contains(strings.ToLower(opts), "environment=") {
				f.Raise(model.Medium, "key sets environment variables at login")
				if e := optionValue(opts, "environment"); e != "" {
					c.Command(&f, e, u.UID == 0)
				}
			}
		}
		out = append(out, f)
	})
	return out
}

var keyTypes = map[string]bool{
	"ssh-rsa": true, "ssh-dss": true, "ssh-ed25519": true, "ssh-ed448": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-xmss@openssh.com": true,
}

func isKeyType(s string) bool {
	return keyTypes[s] || (strings.HasSuffix(s, "-cert-v01@openssh.com") && keyTypes[strings.TrimSuffix(s, "-cert-v01@openssh.com")]) ||
		(strings.HasSuffix(s, "-cert-v01@openssh.com") && keyTypes[strings.Replace(s, "-cert-v01@openssh.com", "@openssh.com", 1)])
}

// parseAuthorizedKey splits "[options] type base64 [comment]". Options are a
// comma-separated list where values may be double-quoted and contain spaces,
// so the options field ends at the first whitespace outside quotes.
func parseAuthorizedKey(l string) (opts, ktype string, blob []byte, comment string, ok bool) {
	rest := l
	if first, _, _ := strings.Cut(rest, " "); !isKeyType(strings.TrimSpace(first)) {
		end := -1
		inQ := false
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '\\':
				if inQ && i+1 < len(rest) {
					i++
				}
			case '"':
				inQ = !inQ
			case ' ', '\t':
				if !inQ {
					end = i
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return "", "", nil, "", false
		}
		opts = rest[:end]
		rest = strings.TrimLeft(rest[end:], " \t")
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 || !isKeyType(fields[0]) {
		return "", "", nil, "", false
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(raw) < 4 {
		return "", "", nil, "", false
	}
	// The blob starts with its own type string; it must agree.
	n := binary.BigEndian.Uint32(raw)
	if int(n)+4 > len(raw) || string(raw[4:4+n]) != fields[0] {
		return "", "", nil, "", false
	}
	return opts, fields[0], raw, strings.Join(fields[2:], " "), true
}

// fingerprint matches `ssh-keygen -lf`: SHA256 of the blob, unpadded base64.
func fingerprint(blob []byte) string {
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// optionValue returns the (unquoted) value of name="..." in an options list.
func optionValue(opts, name string) string {
	lower := strings.ToLower(opts)
	i := 0
	for {
		j := strings.Index(lower[i:], name+"=\"")
		if j < 0 {
			return ""
		}
		j += i
		if j == 0 || lower[j-1] == ',' {
			start := j + len(name) + 2
			var b strings.Builder
			for k := start; k < len(opts); k++ {
				if opts[k] == '\\' && k+1 < len(opts) && opts[k+1] == '"' {
					b.WriteByte('"')
					k++
					continue
				}
				if opts[k] == '"' {
					return b.String()
				}
				b.WriteByte(opts[k])
			}
			return b.String()
		}
		i = j + 1
	}
}

func dedupe(fs []model.Finding) []model.Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		k := f.Check + "\x00" + f.Path + "\x00" + fmt.Sprint(f.Line) + "\x00" + f.Entry
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}
