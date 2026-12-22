package checks

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

// Processes looks at running processes for signs that persistence already
// fired: programs running from deleted files, memory-only (memfd) programs,
// programs in temp directories, LD_PRELOAD in the environment and executable
// mappings of deleted or temp-dir libraries. Live systems only.
func Processes(c *Context) []model.Finding {
	if !c.FS.Live() {
		return nil
	}
	var out []model.Finding
	denied := 0
	ents, _ := c.FS.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name)
		if err != nil || !e.Info.IsDir() {
			continue
		}
		base := "/proc/" + e.Name
		exe, err := c.FS.Readlink(base + "/exe")
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				denied++
			}
			continue // kernel threads have no exe
		}
		commB, _, _ := c.FS.ReadFile(base + "/comm")
		comm := strings.TrimSpace(string(commB))
		f := model.Finding{Check: "process", Path: exe, Entry: comm + " " + exe,
			Title: "process " + comm + " (" + exe + ")"}
		f.Reasons = append(f.Reasons, "pid "+strconv.Itoa(pid))
		cleanExe := strings.TrimSuffix(exe, " (deleted)")
		switch {
		case strings.HasPrefix(exe, "/memfd:"):
			if strings.Contains(exe, "runc") {
				f.Raise(model.Low, "runs from a memfd (runc does this briefly while starting containers)")
			} else {
				f.Raise(model.High, "program runs from a memfd: it has no file on disk")
			}
		case strings.HasSuffix(exe, " (deleted)"):
			fi := c.File(cleanExe)
			if fi.Exists && (fi.PkgStatus == model.PkgVerified || fi.PkgStatus == model.PkgOwned) {
				f.Raise(model.Low, "the binary was replaced on disk after the process started (usually an upgrade waiting for a restart)")
			} else {
				f.Raise(model.High, "program's file was deleted after it started")
			}
		}
		if heur.InTempDir(cleanExe) {
			f.Raise(model.High, "program runs from a world-writable temp directory")
		}
		if h := heur.HiddenComponent(cleanExe); h != "" {
			f.Raise(model.Medium, "program runs from a hidden path ("+h+")")
		}
		if env, _, err := c.FS.ReadFile(base + "/environ"); err == nil {
			for _, kv := range bytes.Split(env, []byte{0}) {
				if bytes.HasPrefix(kv, []byte("LD_PRELOAD=")) && len(kv) > len("LD_PRELOAD=") {
					f.Raise(model.High, "started with "+string(kv))
				}
			}
		}
		if maps, _, err := c.FS.ReadFile(base + "/maps"); err == nil {
			seen := map[string]bool{}
			for _, l := range strings.Split(string(maps), "\n") {
				fs := strings.Fields(l)
				if len(fs) < 6 || !strings.Contains(fs[1], "x") {
					continue
				}
				p := strings.Join(fs[5:], " ")
				if seen[p] || !strings.HasPrefix(p, "/") || p == cleanExe || p == exe {
					continue
				}
				seen[p] = true
				lib := strings.TrimSuffix(p, " (deleted)")
				switch {
				case strings.HasPrefix(p, "/memfd:"):
					// JIT engines (.NET doublemapper, some browsers) map memfds executable.
				case heur.InTempDir(lib):
					f.Raise(model.High, "executable mapping of "+lib+" from a temp directory")
				case strings.HasSuffix(p, " (deleted)") && strings.Contains(path.Base(lib), ".so"):
					if fi := c.File(lib); !fi.Exists || fi.PkgStatus == model.PkgUnowned {
						f.Raise(model.High, "executable mapping of deleted library "+lib)
					}
				}
			}
		}
		if f.Severity > model.Info {
			out = append(out, f)
		}
	}
	if denied > 0 {
		c.Note("%d processes could not be inspected (permission denied); run as root for full coverage", denied)
	}
	return Finish(out)
}
