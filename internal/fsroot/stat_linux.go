//go:build linux

package fsroot

import (
	"io/fs"
	"syscall"
	"time"
)

func fillSys(m *Meta, fi fs.FileInfo) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	m.UID = int(st.Uid)
	m.GID = int(st.Gid)
	m.Nlink = uint64(st.Nlink)
	m.CTime = time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
}

// Xattr reads an extended attribute of the resolved file. It returns nil
// when the attribute is absent.
func (f *FS) Xattr(p, name string) ([]byte, error) {
	r, err := f.Resolve(p)
	if err != nil {
		return nil, err
	}
	host := f.Host(r)
	buf := make([]byte, 256)
	for {
		n, err := syscall.Getxattr(host, name, buf)
		if err == syscall.ERANGE {
			buf = make([]byte, len(buf)*4)
			continue
		}
		if err == syscall.ENODATA || err == syscall.ENOTSUP {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
}
