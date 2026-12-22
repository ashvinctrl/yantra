// Package heur scores command lines and script text found in persistence
// locations. Every rule here is meant to be rare in legitimate boot, login
// and scheduling configuration. Rules describe what the text does, not who
// wrote it, so the reason strings can be read by someone triaging a host.
package heur

import (
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

type Hit struct {
	Severity model.Severity
	Reason   string
}

type rule struct {
	re  *regexp.Regexp
	sev model.Severity
	why string
}

func r(expr string, sev model.Severity, why string) rule {
	return rule{regexp.MustCompile(expr), sev, why}
}

// Word boundaries in RE2 treat "-" and "/" as non-word characters, which is
// what we want for "/usr/bin/nc -e" as well as "nc -e".
var rules = []rule{
	// Interactive network shells.
	r(`/dev/(tcp|udp)/[^\s/]+/[0-9]+`, model.Critical, "bash /dev/tcp or /dev/udp redirection (reverse shell pattern)"),
	r(`\b(nc|ncat|netcat|nc\.traditional|nc\.openbsd)\b[^|;&\n]*\s(-e|-c|--exec|--sh-exec)\s`, model.Critical, "netcat executing a program for a network peer"),
	r(`(?i)\bsocat\b[^\n]*\b(exec|system):`, model.Critical, "socat connecting a program to a socket"),
	r(`\bmkfifo\b[^\n]*\b(nc|ncat|netcat|telnet|openssl)\b`, model.Critical, "named pipe wired to a network client (reverse shell pattern)"),
	r(`\btelnet\b[^\n|]*\|\s*/bin/(ba)?sh\b`, model.Critical, "telnet piped into a shell"),
	r(`(?i)\bpython[0-9.]*\s+-c\s+[^\n]*\bsocket\b[^\n]*\b(connect|bind)\b`, model.Critical, "python one-liner opening a socket"),
	r(`(?i)\bperl\b[^\n]*\s-e\s+[^\n]*\bsocket\b`, model.Critical, "perl one-liner opening a socket"),
	r(`\bphp\b[^\n]*\s-r\s+[^\n]*\b(fsockopen|stream_socket_client)\b`, model.Critical, "php one-liner opening a socket"),
	r(`\bruby\b[^\n]*-rsocket\b`, model.Critical, "ruby one-liner opening a socket"),
	r(`\bopenssl\s+s_client\b[^\n]*\|\s*(/bin/)?(ba)?sh\b`, model.Critical, "openssl client piped into a shell"),
	r(`\b(bash|sh|dash|zsh)\s+-i\b`, model.High, "interactive shell started from a non-interactive location"),

	// Fetch and run.
	r(`\b(curl|wget|fetch)\b[^|\n]*\|\s*(sudo\s+)?(/usr)?(/bin/)?(ba|da|z|k)?sh\b`, model.High, "downloads a script and pipes it to a shell"),
	r(`\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(/usr/bin/)?(python[0-9.]*|perl|ruby|php)\b`, model.High, "downloads code and pipes it to an interpreter"),
	r(`\b(curl|wget)\b[^\n]*\s(-o|-O|--output|--output-document)\s*['"]?/(tmp|var/tmp|dev/shm)/`, model.High, "downloads a file into a world-writable temp directory"),
	r(`\b(curl|wget)\b[^\n]*(;|&&)\s*chmod\s+\+?[0-7]*x`, model.High, "downloads a file and marks it executable"),
	r("(\\b(ba|da|z|k)?sh\\s+-c\\s+|\\beval\\s+|^\\s*|[;&|]\\s*)['\"]?(\\$\\(|`)\\s*(curl|wget|fetch)\\b", model.High, "executes the output of a download (command substitution)"),
	r(`(?i)\bexec\s*\([^\n]*\b(urlopen|requests\.get)\b|\beval\b[^\n]*\b(LWP::Simple|get\s*\(\s*['"]https?:)`, model.High, "interpreter downloads code and executes it"),

	// Encoded or hidden payloads.
	r(`\bbase64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(/bin/)?(ba|da|z)?sh\b`, model.Critical, "decodes base64 and runs it as a shell script"),
	r(`\beval\b[^\n]*\bbase64\b`, model.High, "eval of base64-decoded text"),
	r(`\b(echo|printf)\s+['"]?[A-Za-z0-9+/]{60,}={0,2}['"]?\s*\|\s*base64\b`, model.High, "long inline base64 blob decoded at run time"),
	r(`\bxxd\s+-r\b[^\n]*\|\s*(ba|da|z)?sh\b`, model.High, "hex-decoded text run as a shell script"),
	r(`\bmemfd_create\b`, model.High, "memfd_create: runs code from memory without a file on disk"),

	// Dynamic linker abuse.
	r(`\bLD_PRELOAD\s*=`, model.High, "sets LD_PRELOAD, which injects a library into every program started from here"),
	r(`\bLD_LIBRARY_PATH\s*=\s*['"]?/(tmp|var/tmp|dev/shm)\b`, model.High, "points LD_LIBRARY_PATH at a world-writable temp directory"),
	r(`\bLD_AUDIT\s*=`, model.High, "sets LD_AUDIT, which loads an auditing library into every program started from here"),

	// Shell start-up hooks that run something before every script or keypress.
	r(`(?m)^\s*(export\s+)?BASH_ENV\s*=\s*\S`, model.Medium, "sets BASH_ENV, so every non-interactive bash sources the named file first"),
	r(`\bbind\s+-x\b`, model.Low, "binds a key to a shell command"),

	// Credential capture and anti-forensics.
	r(`(?m)^\s*alias\s+(sudo|su|passwd|login)=`, model.High, "alias replaces a password-handling command (credential capture pattern)"),
	r(`(?m)^\s*alias\s+(ssh|scp|sftp|gpg)=`, model.Medium, "alias wraps a credential-handling command"),
	r(`(?m)^\s*(function\s+)?(sudo|su|passwd)\s*\(\)\s*\{`, model.High, "shell function replaces a password-handling command"),
	r(`\bunset\s+HISTFILE\b|\bHISTFILE\s*=\s*['"]?/dev/null|\bHISTSIZE\s*=\s*['"]?0\b|\bhistory\s+-c\b|\bset\s+\+o\s+history\b`, model.Medium, "disables or clears shell history"),
	r(`\bchattr\s+[-+=]?[a-z]*i\b`, model.Medium, "changes the immutable attribute (used to stop a file being removed)"),
	r(`\bsetenforce\s+0\b`, model.Medium, "turns SELinux enforcement off"),
	r(`\b(iptables|ip6tables)\s+(-F|--flush)\b|\bnft\s+flush\s+ruleset\b|\bufw\s+disable\b`, model.Medium, "flushes or disables the firewall"),

	// Re-persistence and privilege.
	r(`>>?\s*['"]?[^\s'"]*\.ssh/authorized_keys2?\b`, model.High, "writes to an authorized_keys file"),
	r(`\bcrontab\s+-(\s|$)|\|\s*crontab\b`, model.Medium, "installs a crontab from a script"),
	r(`\bchmod\s+([ugoa]*\+[rwx]*s|[0-7]?[2-7][0-7]{3}\b)`, model.High, "sets the setuid or setgid bit"),
	r(`\bsetcap\b[^\n]*cap_(setuid|setgid|sys_admin|dac_override|sys_ptrace|sys_module)`, model.High, "grants a dangerous file capability"),
	r(`\b(useradd|adduser|usermod)\b[^\n]*(-o\b|-u\s*0\b|--non-unique)`, model.High, "creates or changes an account to share UID 0"),
	r(`\becho\b[^\n]*>>\s*/etc/(passwd|shadow|sudoers)\b`, model.Critical, "appends to an account or sudo database"),

	// Miners.
	r(`(?i)\b(xmrig|xmr-stak|minerd|cpuminer|cgminer|nbminer|t-rex)\b|stratum\+(tcp|ssl)://`, model.High, "cryptocurrency miner"),
}

// Text scans command or script text.
func Text(s string) []Hit {
	var hits []Hit
	for _, ru := range rules {
		if ru.re.MatchString(s) {
			hits = append(hits, Hit{ru.sev, ru.why})
		}
	}
	return hits
}

var tempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/var/run/shm/"}

// InTempDir reports whether p lives under a world-writable scratch directory.
func InTempDir(p string) bool {
	for _, d := range tempDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// HiddenComponent reports the first path component that starts with a dot,
// ignoring "." and "..".
func HiddenComponent(p string) string {
	for _, c := range strings.Split(p, "/") {
		if len(c) > 1 && c[0] == '.' && c != ".." {
			return c
		}
	}
	return ""
}

var pathToken = regexp.MustCompile(`(?:^|[\s'"=:;|&(<>])(/[A-Za-z0-9._+@%,/-]+)`)

// Paths extracts absolute paths mentioned in a command, in order, without
// duplicates. Device and proc paths are skipped.
func Paths(cmd string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range pathToken.FindAllStringSubmatch(cmd, -1) {
		if strings.HasPrefix(m[1], "//") {
			continue // the tail of a URL such as https://host/x
		}
		p := path.Clean(m[1])
		if p == "/" || seen[p] {
			continue
		}
		if (strings.HasPrefix(p, "/dev/") && !strings.HasPrefix(p, "/dev/shm/")) || strings.HasPrefix(p, "/proc/") || strings.HasPrefix(p, "/sys/") {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

var interp = regexp.MustCompile(`^(ba|da|z|k)?sh$|^(python|perl|ruby|php|node|nodejs|lua|tclsh)[0-9.]*$`)

// ScriptArg returns the script file an interpreter command runs, as in
// "python3 /var/tmp/x.py" or "/bin/bash /opt/run.sh", or "" when the first
// word is not an interpreter or it runs inline code (-c, -e).
// InlineCode reports whether cmd runs a shell or interpreter on code given
// on its command line (sh -c, python -c, perl -e...), which says nothing
// about what runs even when the interpreter itself is a trusted program.
func InlineCode(cmd string) bool {
	first := FirstWord(cmd)
	if first == "" || !interp.MatchString(path.Base(first)) {
		return false
	}
	seen := false
	for _, w := range strings.Fields(cmd) {
		w = strings.Trim(w, `'"`)
		if !seen {
			seen = w == first
			continue
		}
		if w == "-c" || w == "-e" || w == "-r" || w == "-m" {
			return true
		}
		if !strings.HasPrefix(w, "-") {
			return false
		}
	}
	return false
}

func ScriptArg(cmd string) string {
	first := FirstWord(cmd)
	if first == "" || !interp.MatchString(path.Base(first)) {
		return ""
	}
	f := strings.Fields(cmd)
	seen := false
	for _, w := range f {
		w = strings.Trim(w, `'"`)
		if !seen {
			seen = w == first
			continue
		}
		switch {
		case w == "-c" || w == "-e" || w == "-r" || w == "-m":
			return ""
		case strings.HasPrefix(w, "-"):
			continue
		case strings.HasPrefix(w, "/"):
			return path.Clean(w)
		default:
			return ""
		}
	}
	return ""
}

// FirstWord returns the program a shell command runs first, skipping leading
// VAR=value assignments and common wrappers (env, nohup, nice, sudo...).
func FirstWord(cmd string) string {
	f := strings.Fields(cmd)
	wrappers := map[string]bool{"env": true, "nohup": true, "nice": true, "ionice": true, "sudo": true,
		"exec": true, "command": true, "setsid": true, "chronic": true, "timeout": false}
	for i := 0; i < len(f); i++ {
		w := strings.Trim(f[i], `'"(`)
		if w == "" {
			continue
		}
		if strings.Contains(w, "=") && !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "-") {
			continue // VAR=value
		}
		if strings.HasPrefix(w, "-") || strings.Trim(w, "0123456789") == "" {
			// option or number of a wrapper, e.g. nice -n 10, sudo -u www-data
			switch w {
			case "-u", "-g", "-n", "-c", "-C", "-U", "--user", "--group":
				i++ // the option's value
			}
			continue
		}
		if isWrapper, known := wrappers[path.Base(w)]; known && isWrapper {
			continue
		}
		if w == "timeout" && i+1 < len(f) {
			i++ // skip the duration
			continue
		}
		return w
	}
	return ""
}
