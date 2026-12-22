package checks

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

type dockerConfig struct {
	Name   string
	Config struct {
		Image      string
		Cmd        []string
		Entrypoint []string
	}
}

type dockerHost struct {
	Privileged    bool
	PidMode       string
	NetworkMode   string
	Binds         []string
	CapAdd        []string
	RestartPolicy struct{ Name string }
}

// Containers covers Docker containers that restart on their own (and so
// survive reboots) and Podman quadlet units. A privileged container, or one
// with the host's root filesystem or Docker socket mounted, is root on the
// host.
func Containers(c *Context) []model.Finding {
	var out []model.Finding
	for _, dir := range c.globAll("/var/lib/docker/containers/*") {
		var cfg dockerConfig
		var host dockerHost
		cb, _, err1 := c.FS.ReadFile(path.Join(dir, "config.v2.json"))
		hb, _, err2 := c.FS.ReadFile(path.Join(dir, "hostconfig.json"))
		if err1 != nil || err2 != nil || json.Unmarshal(cb, &cfg) != nil || json.Unmarshal(hb, &host) != nil {
			continue
		}
		name := strings.TrimPrefix(cfg.Name, "/")
		cmd := strings.Join(append(append([]string{}, cfg.Config.Entrypoint...), cfg.Config.Cmd...), " ")
		f := model.Finding{Check: "containers", Technique: "T1610", Path: path.Join(dir, "hostconfig.json"), Entry: name + " " + cfg.Config.Image,
			Title: "Docker container " + name + " (" + cfg.Config.Image + ")"}
		restarts := host.RestartPolicy.Name == "always" || host.RestartPolicy.Name == "unless-stopped"
		if restarts {
			f.Reasons = append(f.Reasons, "restart policy "+host.RestartPolicy.Name+": the daemon starts it again at every boot")
		}
		escape := []string{}
		if host.Privileged {
			escape = append(escape, "privileged")
		}
		if host.PidMode == "host" {
			escape = append(escape, "host PID namespace")
		}
		for _, b := range host.Binds {
			src := strings.SplitN(b, ":", 2)[0]
			if src == "/" || src == "/etc" || src == "/root" || src == "/var/run/docker.sock" || src == "/run/docker.sock" || src == "/proc" || src == "/dev" {
				escape = append(escape, "mounts host "+src)
			}
		}
		for _, cp := range host.CapAdd {
			switch strings.ToUpper(strings.TrimPrefix(strings.ToUpper(cp), "CAP_")) {
			case "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "ALL":
				escape = append(escape, "adds "+cp)
			}
		}
		if len(escape) > 0 {
			sev := model.Medium
			if restarts {
				sev = model.High
			}
			why := "has root-equivalent access to the host (" + strings.Join(escape, ", ") + ")"
			if restarts {
				why += " and restarts at every boot"
			}
			f.Raise(sev, why)
		}
		for _, h := range heur.Text(cmd) {
			f.Raise(h.Severity, "container command: "+h.Reason)
		}
		if cmd != "" {
			f.Reasons = append(f.Reasons, "command: "+clip(cmd, 200))
		}
		if restarts || f.Severity > model.Info {
			out = append(out, f)
		}
	}
	// Podman quadlets become systemd units at boot.
	var quadlets []string
	for _, pat := range []string{"/etc/containers/systemd/*.container", "/usr/share/containers/systemd/*.container", "/etc/containers/systemd/users/*.container"} {
		quadlets = append(quadlets, c.globAll(pat)...)
	}
	for _, u := range c.Homes() {
		quadlets = append(quadlets, c.globAll(path.Join(u.Home, ".config/containers/systemd/*.container"))...)
	}
	for _, p := range quadlets {
		fi := c.File(p)
		var image, exec string
		var flags []string
		c.Lines(p, func(_ int, l string) {
			k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
			if !ok {
				return
			}
			v = strings.TrimSpace(v)
			switch strings.TrimSpace(k) {
			case "Image":
				image = v
			case "Exec":
				exec = v
			case "PodmanArgs":
				if strings.Contains(v, "--privileged") || strings.Contains(v, "--pid=host") || strings.Contains(v, "--pid host") {
					flags = append(flags, v)
				}
			case "SecurityLabelDisable":
				if v == "true" {
					flags = append(flags, "SecurityLabelDisable=true")
				}
			case "Volume":
				if strings.HasPrefix(v, "/:") || strings.HasPrefix(v, "/run/podman/podman.sock") {
					flags = append(flags, "Volume="+v)
				}
			}
		})
		f := model.Finding{Check: "containers", Technique: "T1610", Path: p, Entry: image + " " + exec,
			Title: "Podman quadlet " + path.Base(p) + " (" + image + ")", File: fi}
		c.ScoreFile(&f, fi, true)
		if len(flags) > 0 {
			f.Raise(model.Medium, "container started at boot with host-level access: "+strings.Join(flags, ", "))
		}
		for _, h := range heur.Text(exec) {
			f.Raise(h.Severity, "container command: "+h.Reason)
		}
		out = append(out, f)
	}
	return Finish(out)
}
