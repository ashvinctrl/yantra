package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

var envLine = regexp.MustCompile(`^\s*[A-Za-z_][A-Za-z0-9_]*\s*=`)

// runParts matches the names Debian's run-parts accepts by default. Files
// such as backup.sh in /etc/cron.daily are silently never run there.
var runParts = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Cron covers system and user crontabs, anacron and the cron.* directories.
func Cron(c *Context) []model.Finding {
	var out []model.Finding
	system := []string{"/etc/crontab"}
	for _, e := range c.FS.Files("/etc/cron.d") {
		system = append(system, e.Path)
	}
	for _, p := range system {
		out = append(out, c.crontab(p, "", true)...)
	}
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron", "/var/spool/cron/tabs"} {
		for _, e := range c.FS.Files(dir) {
			out = append(out, c.crontab(e.Path, e.Name, false)...)
		}
	}
	out = append(out, c.anacrontab()...)
	for _, period := range []string{"hourly", "daily", "weekly", "monthly", "yearly"} {
		dir := "/etc/cron." + period
		for _, e := range c.FS.Files(dir) {
			if e.Name == ".placeholder" {
				continue
			}
			f := model.Finding{
				Check: "cron", Technique: "T1053.003", Path: e.Path, Entry: e.Name,
				Title: "script run " + period + " by cron",
			}
			fi := c.File(e.Path)
			f.File = fi
			c.ScoreFile(&f, fi, true)
			if c.Pkg.Kind == "dpkg" && !runParts.MatchString(e.Name) {
				f.Reasons = append(f.Reasons, "run-parts skips this name on Debian-family systems, so it does not actually run")
			}
			if fi.PkgStatus != model.PkgVerified {
				c.CommandLines(&f, e.Path, true)
			}
			out = append(out, f)
		}
	}
	return Finish(out)
}

// crontab parses one crontab. user is set for per-user spool files, which
// have no user column.
func (c *Context) crontab(p, user string, systemFormat bool) []model.Finding {
	var out []model.Finding
	fi := c.File(p)
	c.LogicalLines(p, func(n int, l string) {
		if isComment(l) || envLine.MatchString(l) {
			return
		}
		fields := strings.Fields(l)
		sched := 5
		if strings.HasPrefix(fields[0], "@") {
			sched = 1
		}
		need := sched + 1
		if systemFormat {
			need++
		}
		if len(fields) < need {
			return
		}
		runAs := user
		cmdStart := sched
		if systemFormat {
			runAs = fields[sched]
			cmdStart++
		}
		cmd := strings.Join(fields[cmdStart:], " ")
		// An unescaped % ends the command; the rest is fed on stdin.
		if i := unescapedPercent(cmd); i >= 0 {
			cmd = cmd[:i]
		}
		f := model.Finding{
			Check: "cron", Technique: "T1053.003", Path: p, Line: n, Entry: l,
			Title: fmt.Sprintf("cron job for %s: %s", runAs, strings.Join(fields[:sched], " ")),
			File:  fi,
		}
		c.ScoreFile(&f, fi, true)
		if fields[0] == "@reboot" {
			f.Raise(model.Low, "runs at every boot")
		}
		if sched == 5 && strings.Join(fields[:5], " ") == "* * * * *" {
			f.Raise(model.Low, "runs every minute")
		}
		if fi.PkgStatus != model.PkgVerified {
			c.Command(&f, cmd, runAs == "root")
		}
		out = append(out, f)
	})
	return out
}

func unescapedPercent(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '%' {
			return i
		}
	}
	return -1
}

func (c *Context) anacrontab() []model.Finding {
	var out []model.Finding
	p := "/etc/anacrontab"
	fi := c.File(p)
	c.LogicalLines(p, func(n int, l string) {
		if isComment(l) || envLine.MatchString(l) {
			return
		}
		fields := strings.Fields(l)
		if len(fields) < 4 {
			return
		}
		f := model.Finding{
			Check: "cron", Technique: "T1053.003", Path: p, Line: n, Entry: l,
			Title: "anacron job " + fields[2], File: fi,
		}
		c.ScoreFile(&f, fi, true)
		if fi.PkgStatus != model.PkgVerified {
			c.Command(&f, strings.Join(fields[3:], " "), true)
		}
		out = append(out, f)
	})
	return out
}

// CommandLines scores every command line of a script or command file,
// prefixing reasons with their line number.
func (c *Context) CommandLines(f *model.Finding, p string, runsAsRoot bool) {
	seenTarget := map[string]bool{}
	for _, t := range f.Targets {
		seenTarget[t.Path] = true
	}
	c.LogicalLines(p, func(n int, l string) {
		if isComment(l) {
			return
		}
		var tmp model.Finding
		c.command(&tmp, l, runsAsRoot, true)
		for _, r := range tmp.Reasons {
			f.Raise(tmp.Severity, fmt.Sprintf("line %d: %s", n, r))
		}
		for _, t := range tmp.Targets {
			if !seenTarget[t.Path] {
				seenTarget[t.Path] = true
				f.Targets = append(f.Targets, t)
			}
		}
	})
}
