package checks

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

// Directories never walked: virtual filesystems, other mounts, and container
// or snap stores that hold other systems' files.
var walkSkip = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true, "/mnt": true, "/media": true,
	"/snap": true, "/var/lib/snapd": true, "/var/lib/docker": true, "/var/lib/containerd": true,
	"/var/lib/containers": true, "/var/lib/lxd": true, "/var/snap": true, "/lost+found": true,
}

// But scratch filesystems under /dev and /run are walked on their own.
var walkExtra = []string{"/dev/shm", "/run/shm"}

var capNames = []string{
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
	"setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
	"ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
	"sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
	"lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
	"wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
}

// Capabilities that amount to root.
var dangerousCaps = map[int]bool{0: true, 1: true, 2: true, 3: true, 6: true, 7: true, 8: true,
	16: true, 17: true, 19: true, 21: true, 31: true, 39: true}

var interpreterName = regexp.MustCompile(`^(ba|da|z|k|c|tc|fi|a)?sh$|^(python|perl|ruby|php|lua|tclsh|node|nodejs|gdb|vim?|busybox|env|awk|gawk|mawk|nawk)[0-9.]*$`)

type caps struct {
	permitted uint64
	effective bool
}

func parseCaps(b []byte) (caps, bool) {
	if len(b) < 12 {
		return caps{}, false
	}
	magic := binary.LittleEndian.Uint32(b[0:4])
	c := caps{effective: magic&1 != 0, permitted: uint64(binary.LittleEndian.Uint32(b[4:8]))}
	if rev := magic & 0xFF000000; rev >= 0x02000000 && len(b) >= 20 {
		c.permitted |= uint64(binary.LittleEndian.Uint32(b[12:16])) << 32
	}
	return c, true
}

func (c caps) names() (all []string, dangerous []string) {
	for i, n := range capNames {
		if c.permitted&(1<<uint(i)) != 0 {
			all = append(all, "cap_"+n)
			if dangerousCaps[i] {
				dangerous = append(dangerous, "cap_"+n)
			}
		}
	}
	return
}

func (c caps) String() string {
	all, _ := c.names()
	s := strings.Join(all, ",") + "="
	if c.effective {
		s += "e"
	}
	return s + "p"
}

// PrivFiles walks the filesystem for setuid/setgid files and files with
// capabilities, which are a common way to keep root after a reboot.
func PrivFiles(c *Context) []model.Finding {
	var out []model.Finding
	shells := c.interpreterHashes()
	mounts := c.skippedMounts()
	skip := func(p string) bool {
		if walkSkip[p] {
			return true
		}
		if t, ok := mounts[p]; ok {
			c.Note("did not walk %s (%s filesystem) for setuid/capability files", p, t)
			return true
		}
		return false
	}
	visit := func(p string, d fs.DirEntry) {
		if !d.Type().IsRegular() {
			return
		}
		info, err := d.Info()
		if err != nil {
			return
		}
		mode := info.Mode()
		suid := mode&fs.ModeSetuid != 0
		sgid := mode&fs.ModeSetgid != 0
		var cp caps
		hasCaps := false
		if mode.Perm()&0o111 != 0 {
			if raw, err := c.FS.Xattr(p, "security.capability"); err == nil && raw != nil {
				cp, hasCaps = parseCaps(raw)
			}
		}
		if !suid && !sgid && !hasCaps {
			return
		}
		fi := c.File(p)
		f := model.Finding{Check: "privfiles", Path: p, File: fi}
		name := path.Base(p)
		copyOf := shells[fi.SHA256]
		if r, _ := c.FS.Resolve(p); copyOf == r {
			copyOf = "" // it is the original, not a copy
		}
		isInterp := copyOf != "" || interpreterName.MatchString(name)
		if suid || sgid {
			f.Technique = "T1548.001"
			bits := []string{}
			if suid {
				bits = append(bits, "setuid")
			}
			if sgid {
				bits = append(bits, "setgid")
			}
			f.Entry = strings.Join(bits, "+") + fmt.Sprintf(" uid=%d", fi.UID)
			f.Title = strings.Join(bits, "+") + " file " + p
			if suid && isInterp && c.rootOwned(fi.UID) {
				what := name
				if copyOf != "" {
					what = "copy of " + copyOf
				}
				f.Raise(model.Critical, "setuid-root "+what+": any user who runs it gets a root shell")
			}
		}
		if hasCaps {
			if f.Technique == "" {
				f.Technique = "T1548"
			}
			_, danger := cp.names()
			if f.Entry != "" {
				f.Entry += " "
			}
			f.Entry += cp.String()
			if f.Title == "" {
				f.Title = "file capabilities on " + p
			}
			if len(danger) > 0 && isInterp {
				f.Raise(model.Critical, "interpreter or shell with "+strings.Join(danger, ",")+": any user who runs it can become root")
			} else if len(danger) > 0 && fi.PkgStatus != model.PkgVerified {
				f.Raise(model.High, "root-equivalent capabilities ("+strings.Join(danger, ",")+") on a file no package vouches for")
			}
		}
		c.ScoreFile(&f, fi, false)
		switch fi.PkgStatus {
		case model.PkgUnowned:
			if suid && c.rootOwned(fi.UID) {
				f.Raise(model.High, "setuid-root file not shipped by any package")
			} else {
				f.Raise(model.Medium, "privileged file not shipped by any package")
			}
		case model.PkgUnknown:
			f.Reasons = append(f.Reasons, "no package database to vouch for this privileged file")
		}
		if heur.HiddenComponent(p) != "" {
			f.Raise(model.High, "privileged file under a hidden path")
		}
		if strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/root/") {
			f.Raise(model.High, "privileged file inside a home directory")
		}
		out = append(out, f)
	}
	n, err := c.FS.Walk("/", skip, visit)
	if err != nil {
		c.Note("filesystem walk stopped early: %v", err)
	}
	for _, d := range walkExtra {
		m, _ := c.FS.Walk(d, nil, visit)
		n += m
	}
	if n > 0 {
		c.Note("%d directories could not be read during the setuid/capability walk (run as root for full coverage)", n)
	}
	return Finish(out)
}

// interpreterHashes maps sha256 -> path for the system's shells and
// interpreters, so a renamed setuid copy is still recognised.
func (c *Context) interpreterHashes() map[string]string {
	out := map[string]string{}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/local/bin"} {
		for _, e := range c.FS.Files(dir) {
			if !interpreterName.MatchString(e.Name) || e.Name == "env" {
				continue
			}
			r, err := c.FS.Resolve(e.Path)
			if err != nil {
				continue
			}
			if h := c.sha256(r); h != "" {
				if _, ok := out[h]; !ok {
					out[h] = r
				}
			}
		}
	}
	return out
}

// Filesystem types the walk does not enter: network shares (slow, and not
// this host's files), virtual filesystems and read-only package images.
var noWalkFS = map[string]bool{
	"9p": true, "drvfs": true, "nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true,
	"ceph": true, "glusterfs": true, "lustre": true, "davfs": true, "afs": true, "gpfs": true,
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true, "debugfs": true,
	"tracefs": true, "configfs": true, "securityfs": true, "pstore": true, "bpf": true,
	"binfmt_misc": true, "autofs": true, "mqueue": true, "hugetlbfs": true, "fusectl": true,
	"squashfs": true, "iso9660": true, "efivarfs": true,
}

// skippedMounts maps target paths of mount points the walk should not
// enter to their filesystem type, from the host's /proc/self/mountinfo.
// For --root scans only mounts inside the root are considered.
func (c *Context) skippedMounts() map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return out
	}
	root := filepath.ToSlash(c.FS.Root())
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(f) {
			continue
		}
		mp, typ := unescapeMount(f[4]), f[sep+1]
		if !noWalkFS[typ] && !strings.HasPrefix(typ, "fuse.") && typ != "fuse" {
			continue
		}
		if !c.FS.Live() {
			if !strings.HasPrefix(mp, root+"/") {
				continue
			}
			mp = strings.TrimPrefix(mp, root)
		}
		if mp != "/" {
			out[path.Clean(mp)] = typ
		}
	}
	return out
}

// unescapeMount decodes the octal escapes (\040 for space) in mountinfo.
func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
