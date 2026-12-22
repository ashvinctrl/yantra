package checks

import (
	"io/fs"
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

// Interactive programs read startup files that can run commands: git,
// vim, tmux, screen, gdb, readline and bash completion. They run as
// whoever starts the program, which on an admin's box is often root.
var appConfigs = []configSpec{
	{tech: "T1546", files: []string{"/etc/gitconfig"}, userFiles: []string{".gitconfig", ".config/git/config"}, comments: "#;", rules: []directive{
		d(`(?i)^fsmonitor\s*=\s*(?P<cmd>[/~$".].*)$`, "git fsmonitor hook", model.Low, "git runs this on every status, diff and commit in any repository"),
		{re: mustRe(`(?i)^hookspath\s*=\s*(?P<cmd>\S.*)$`), title: "git hooks directory for every repository", sev: model.Low,
			why: "git runs the hooks in this directory for every repository, instead of each repository's own", noCmd: true},
		d(`(?i)^(pager|sshcommand|askpass|editor|external|textconv|clean|smudge|process|helper|program|cmd|tool)\s*=\s*(?P<cmd>.+)$`, "git runs a configured command", model.Info, ""),
		d(`(?i)^\w[\w.-]*\s*=\s*"?!(?P<cmd>.+)$`, "git alias runs a shell command", model.Info, ""),
		d(`(?i)^(log|diff|show|branch)\s*=\s*(?P<cmd>.+)$`, "git pager for a subcommand", model.Info, ""),
	}},
	{tech: "T1546", files: []string{"/etc/vim/vimrc", "/etc/vim/vimrc.local", "/etc/vimrc", "/usr/share/vim/vimrc", "/etc/xdg/nvim/sysinit.vim",
		"/usr/share/vim/vim*/plugin/*.vim", "/usr/share/vim/vimfiles/plugin/*.vim", "/usr/share/nvim/runtime/plugin/*.vim"},
		userFiles: []string{".vimrc", ".vim/vimrc", ".config/nvim/init.vim", ".vim/plugin/*.vim", ".config/nvim/plugin/*.vim", ".exrc"},
		comments:  "\"", rules: []directive{
			d(`^(silent!?\s+)?(exe(cute)?\s+['"])?!(?P<cmd>[^'"]+)`, "vim startup file runs a shell command", model.Low, "runs a shell command every time vim starts"),
			d(`\b(system|systemlist|job_start|jobstart|termopen)\s*\(\s*\[?\s*'(?P<cmd>[^']+)'`, "vim startup file runs a shell command", model.Low, "runs a shell command when vim starts or on an event"),
			d(`\b(system|systemlist|job_start|jobstart|termopen)\s*\(\s*\[?\s*"(?P<cmd>[^"]+)"`, "vim startup file runs a shell command", model.Low, "runs a shell command when vim starts or on an event"),
			d(`^autocmd\b.*\b(silent!?\s+)?!(?P<cmd>[^|]+)`, "vim autocommand runs a shell command", model.Low, "runs a shell command whenever the autocommand event fires"),
			{re: mustRe(`^(py3?|python3?|pyx|perl|ruby|lua)(do|file)?\b\s*(?P<cmd>.*(os\.system|subprocess|socket|popen|base64|exec\(|eval\().*)$`),
				title: "vim startup file runs interpreter code", sev: model.Medium, why: "embedded interpreter code that runs programs, opens sockets or decodes payloads", noCmd: true},
		}},
	{tech: "T1546", files: []string{"/etc/tmux.conf"}, userFiles: []string{".tmux.conf", ".config/tmux/tmux.conf"}, rules: []directive{
		d(`^(run-shell|run)\s+(-b\s+)?(-t\s+\S+\s+)?['"]?(?P<cmd>[^'"]+)`, "tmux runs a shell command", model.Low, "runs when the tmux server starts or the config is reloaded"),
		d(`^set-hook\b.*\b(run-shell|run)\s+['"]?(?P<cmd>[^'"]+)`, "tmux hook runs a shell command", model.Low, "runs a shell command whenever the tmux event fires"),
		d(`^(if-shell|if)\s+(-b\s+)?['"](?P<cmd>[^'"]+)`, "tmux conditional runs a shell command", model.Info, ""),
	}},
	{tech: "T1546", files: []string{"/etc/screenrc"}, userFiles: []string{".screenrc"}, rules: []directive{
		d(`^exec\s+(?P<cmd>.+)$`, "screen runs a command", model.Low, "runs every time screen starts"),
		d(`^backtick\s+\d+\s+\d+\s+\d+\s+(?P<cmd>.+)$`, "screen status command", model.Low, "runs repeatedly while screen is open"),
	}},
	{tech: "T1546", files: []string{"/etc/gdb/gdbinit", "/etc/gdb/gdbinit.d/*", "/etc/gdbinit"}, userFiles: []string{".gdbinit", ".config/gdb/gdbinit"}, rules: []directive{
		d(`^(shell|!|pipe)\s*(?P<cmd>.+)$`, "gdb startup file runs a shell command", model.Low, "runs every time gdb starts"),
		{re: mustRe(`^(python|python-interactive|pi)\b\s*(?P<cmd>.*)$`), title: "gdb startup file runs Python", sev: model.Low, why: "runs Python code every time gdb starts", noCmd: true},
	}},
	{tech: "T1546", files: []string{"/etc/inputrc"}, userFiles: []string{".inputrc"}, rules: []directive{
		{re: mustRe(`^"[^"]+"\s*:\s*"(?P<cmd>[^"]*\\[nr][^"]*)"`), title: "readline key binding types and runs a command", sev: model.Low,
			why: "pressing the key types this text and presses Enter in every readline program", noCmd: true},
	}},
}

var appHooks = []hookSpec{
	{tech: "T1546.004", title: "bash completion script (sourced by every interactive bash)", paths: []string{"/etc/bash_completion.d"}, unowned: model.Low},
	{tech: "T1546.004", title: "bash completion script (sourced by interactive bash on first use)",
		paths: []string{"/usr/share/bash-completion/completions", "/usr/local/share/bash-completion/completions"}, unowned: model.Medium},
	{tech: "T1546.004", title: "bash completion startup file", paths: []string{"/etc/bash_completion", "/usr/share/bash-completion/bash_completion"}, file: true, unowned: model.Medium},
	// /etc/skel is copied, not run: only the copies that will run matter.
	{tech: "T1546", title: "startup file copied into every new home directory", paths: []string{"/etc/skel"}, dotfiles: true},
	{tech: "T1546", title: "autostart or user unit copied into every new home directory",
		paths: []string{"/etc/skel/.config/autostart", "/etc/skel/.config/systemd/user"}, dotfiles: true},
}

// Apps covers command-running startup files of interactive programs, bash
// completion, /etc/skel, ~/.lessfilter and git hooks in home directories.
func Apps(c *Context) []model.Finding {
	out := c.configs("apps", appConfigs)
	out = append(out, c.hooks("apps", appHooks)...)
	for _, u := range c.Homes() {
		root := u.UID == 0
		for _, rel := range []string{".bash_completion", ".local/share/bash-completion/completions/*", ".lessfilter", ".config/lesskey"} {
			for _, p := range c.globAll(path.Join(u.Home, rel)) {
				st, err := c.FS.Stat(p)
				if err != nil || st.IsDir() {
					continue
				}
				title := "bash completion for " + u.Name
				if strings.Contains(p, "less") {
					title = "less input filter for " + u.Name + " (runs on every file less opens)"
				}
				fi := c.File(p)
				f := model.Finding{Check: "apps", Technique: "T1546", Path: p, Entry: path.Base(p), Title: title, File: fi}
				c.ScoreFile(&f, fi, root)
				if strings.HasSuffix(p, ".lessfilter") {
					f.Raise(model.Low, "less runs this program for every file it opens (through lesspipe)")
				}
				c.CommandLines(&f, p, root)
				out = append(out, f)
			}
		}
		out = append(out, c.gitHooks(u)...)
	}
	return Finish(out)
}

// gitHooks lists hooks in repositories under a home directory (a few levels
// deep). Hooks run as whoever commits, checks out or merges.
func (c *Context) gitHooks(u User) []model.Finding {
	var out []model.Finding
	base := path.Clean(u.Home)
	depth := func(p string) int { return strings.Count(strings.TrimPrefix(p, base), "/") }
	skip := func(p string) bool {
		n := path.Base(p)
		return depth(p) > 5 || n == "node_modules" || n == ".cache" || n == ".local" || n == ".npm" || n == ".cargo" ||
			n == ".rustup" || n == "go" || n == ".venv" || n == "venv" || n == "snap" || n == ".mozilla" || n == ".config"
	}
	c.FS.Walk(base, skip, func(p string, de fs.DirEntry) {
		if de.IsDir() || path.Base(path.Dir(p)) != "hooks" || path.Base(path.Dir(path.Dir(p))) != ".git" {
			return
		}
		name := de.Name()
		if strings.HasSuffix(name, ".sample") || ignoredName(name) {
			return
		}
		fi := c.File(p)
		repo := path.Dir(path.Dir(path.Dir(p)))
		f := model.Finding{Check: "apps", Technique: "T1546", Path: p, Entry: name,
			Title: "git " + name + " hook in " + repo, File: fi}
		c.ScoreFile(&f, fi, u.UID == 0)
		c.CommandLines(&f, p, u.UID == 0)
		out = append(out, f)
	})
	return out
}
