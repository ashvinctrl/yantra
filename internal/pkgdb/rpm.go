package pkgdb

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"strings"
)

// rpm stores one header blob per installed package. Modern Fedora, RHEL 9
// and their rebuilds keep the blobs in SQLite (rpmdb.sqlite); openSUSE uses
// rpm's own "ndb" format (Packages.db); RHEL 8 and older keep them in a
// Berkeley DB hash file (Packages). All three are read here.

const (
	tagName          = 1000
	tagFileModes     = 1030
	tagFileDigests   = 1035
	tagFileFlags     = 1037
	tagDirIndexes    = 1116
	tagBaseNames     = 1117
	tagDirNames      = 1118
	tagFileDigestAlg = 5011

	rpmFileConfig = 1 << 0
	rpmFileGhost  = 1 << 6

	maxRpmDB = 1 << 30
)

var rpmAlgos = map[uint32]func() hash.Hash{1: md5.New, 2: sha1.New, 8: sha256.New, 9: sha512.New384, 10: sha512.New}

type rpmHeader struct {
	tags map[uint32]rpmTag
	data []byte
}

type rpmTag struct {
	typ, off, count uint32
}

func parseRpmHeader(b []byte) (*rpmHeader, error) {
	if len(b) < 8 {
		return nil, errors.New("short header")
	}
	il, dl := binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint32(b[4:8])
	if il > 1<<16 || dl > 1<<28 || 8+16*uint64(il)+uint64(dl) > uint64(len(b)) {
		return nil, errors.New("header sizes out of range")
	}
	h := &rpmHeader{tags: map[uint32]rpmTag{}, data: b[8+16*il : 8+16*il+dl]}
	for i := uint32(0); i < il; i++ {
		e := b[8+16*i:]
		h.tags[binary.BigEndian.Uint32(e[0:4])] = rpmTag{binary.BigEndian.Uint32(e[4:8]), binary.BigEndian.Uint32(e[8:12]), binary.BigEndian.Uint32(e[12:16])}
	}
	return h, nil
}

func (h *rpmHeader) strings(tag uint32) []string {
	t, ok := h.tags[tag]
	if !ok || (t.typ != 6 && t.typ != 8 && t.typ != 9) || t.off >= uint32(len(h.data)) {
		return nil
	}
	n := t.count
	if t.typ == 6 {
		n = 1
	}
	b := h.data[t.off:]
	if uint64(n) > uint64(len(b)) { // every string needs at least its NUL
		return nil
	}
	out := make([]string, 0, n)
	for i := uint32(0); i < n; i++ {
		j := 0
		for j < len(b) && b[j] != 0 {
			j++
		}
		if j == len(b) {
			return nil
		}
		out = append(out, string(b[:j]))
		b = b[j+1:]
	}
	return out
}

func (h *rpmHeader) ints(tag uint32) []uint32 {
	t, ok := h.tags[tag]
	if !ok || t.count > 1<<22 {
		return nil
	}
	size := map[uint32]uint32{2: 1, 3: 2, 4: 4}[t.typ]
	if size == 0 || uint64(t.off)+uint64(t.count)*uint64(size) > uint64(len(h.data)) {
		return nil
	}
	out := make([]uint32, t.count)
	for i := range out {
		p := h.data[t.off+uint32(i)*size:]
		switch size {
		case 1:
			out[i] = uint32(p[0])
		case 2:
			out[i] = uint32(binary.BigEndian.Uint16(p))
		case 4:
			out[i] = binary.BigEndian.Uint32(p)
		}
	}
	return out
}

func (db *DB) readAll(p string) ([]byte, error) {
	fh, err := db.fs.Open(p)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	return io.ReadAll(io.LimitReader(fh, maxRpmDB))
}

// loadRpm returns an error describing why the database could not be read.
func (db *DB) loadRpm() error {
	for _, dir := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
		if db.fs.Exists(dir + "/rpmdb.sqlite") {
			main, err := db.readAll(dir + "/rpmdb.sqlite")
			if err != nil {
				return err
			}
			wal, _ := db.readAll(dir + "/rpmdb.sqlite-wal")
			s, err := openSQLite(main, wal)
			if err != nil {
				return err
			}
			root, err := s.tableRoot("Packages")
			if err != nil {
				return err
			}
			return s.scanTable(root, func(cols []any) {
				if len(cols) >= 2 {
					if blob, ok := cols[1].([]byte); ok {
						db.addRpmHeader(blob)
					}
				}
			})
		}
		if db.fs.Exists(dir + "/Packages.db") {
			b, err := db.readAll(dir + "/Packages.db")
			if err != nil {
				return err
			}
			return db.loadNdb(b)
		}
	}
	for _, dir := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
		if db.fs.Exists(dir + "/Packages") {
			b, err := db.readAll(dir + "/Packages")
			if err != nil {
				return err
			}
			return db.loadBdb(b)
		}
	}
	return errors.New("no rpm database found")
}

// loadBdb reads a Berkeley DB hash database the way rpm uses it: every
// key/data pair on the hash pages, where the data is a package header,
// stored inline or (almost always) in a chain of overflow pages.
func (db *DB) loadBdb(b []byte) error {
	if len(b) < 512 {
		return errors.New("not a Berkeley DB file")
	}
	var bo binary.ByteOrder = binary.LittleEndian
	switch {
	case binary.LittleEndian.Uint32(b[12:16]) == 0x061561:
	case binary.BigEndian.Uint32(b[12:16]) == 0x061561:
		bo = binary.BigEndian
	default:
		return errors.New("not a Berkeley DB hash database")
	}
	ps := int(bo.Uint32(b[20:24]))
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return fmt.Errorf("bad Berkeley DB page size %d", ps)
	}
	pages := len(b) / ps
	const (
		pHashUnsorted, pOverflow, pHash = 2, 7, 13
		hKeyData, hOffPage              = 1, 3
		hdr                             = 26
	)
	page := func(n uint32) []byte {
		if int(n) >= pages {
			return nil
		}
		return b[int(n)*ps : int(n+1)*ps]
	}
	overflow := func(first uint32, total uint32) []byte {
		if uint64(total) > uint64(len(b)) {
			return nil
		}
		out := make([]byte, 0, total)
		for n, hops := first, 0; n != 0 && uint32(len(out)) < total; hops++ {
			pg := page(n)
			if pg == nil || hops > pages || pg[25] != pOverflow {
				return nil
			}
			l := int(bo.Uint16(pg[22:24]))
			if hdr+l > ps {
				return nil
			}
			out = append(out, pg[hdr:hdr+l]...)
			n = bo.Uint32(pg[16:20])
		}
		if uint32(len(out)) < total {
			return nil
		}
		return out[:total]
	}
	found := 0
	for n := 1; n < pages; n++ {
		pg := page(uint32(n))
		if t := pg[25]; t != pHash && t != pHashUnsorted {
			continue
		}
		entries := int(bo.Uint16(pg[20:22]))
		if hdr+2*entries > ps {
			continue
		}
		off := func(i int) int { return int(bo.Uint16(pg[hdr+2*i:])) }
		for i := 1; i < entries; i += 2 { // items alternate key, data
			o := off(i)
			if o >= ps {
				continue
			}
			switch pg[o] {
			case hOffPage:
				if o+12 > ps {
					continue
				}
				if blob := overflow(bo.Uint32(pg[o+4:o+8]), bo.Uint32(pg[o+8:o+12])); blob != nil {
					db.addRpmHeader(blob)
					found++
				}
			case hKeyData:
				end := ps // items fill the page from the end, so the previous item bounds this one
				if i > 0 {
					if p := off(i - 1); p > o && p <= ps {
						end = p
					}
				}
				db.addRpmHeader(pg[o+1 : end])
				found++
			}
		}
	}
	if found == 0 {
		return errors.New("no packages found in Berkeley DB database")
	}
	return nil
}

// loadNdb reads rpm's ndb package store: a 32-byte header, an array of
// 16-byte slots, and blobs addressed in 16-byte blocks. All little-endian.
func (db *DB) loadNdb(b []byte) error {
	const pageSize, blk = 4096, 16
	le := binary.LittleEndian
	if len(b) < 32 || string(b[0:4]) != "RpmP" {
		return errors.New("not an rpm ndb database")
	}
	slotPages := le.Uint32(b[12:16])
	end := uint64(slotPages) * pageSize
	if end > uint64(len(b)) {
		end = uint64(len(b))
	}
	n := 0
	for off := uint64(32); off+16 <= end; off += 16 {
		s := b[off : off+16]
		if string(s[0:4]) != "Slot" {
			continue
		}
		idx, blkoff := le.Uint32(s[4:8]), le.Uint32(s[8:12])
		if idx == 0 {
			continue
		}
		bo := uint64(blkoff) * blk
		if bo+16 > uint64(len(b)) || string(b[bo:bo+4]) != "BlbS" || le.Uint32(b[bo+4:bo+8]) != idx {
			continue
		}
		l := uint64(le.Uint32(b[bo+12 : bo+16]))
		if bo+16+l > uint64(len(b)) {
			continue
		}
		db.addRpmHeader(b[bo+16 : bo+16+l])
		n++
	}
	if n == 0 {
		return errors.New("no packages found in ndb database")
	}
	return nil
}

func (db *DB) addRpmHeader(blob []byte) {
	h, err := parseRpmHeader(blob)
	if err != nil {
		return
	}
	names := h.strings(tagName)
	if len(names) == 0 {
		return
	}
	pkg := names[0]
	base, dirs, idx := h.strings(tagBaseNames), h.strings(tagDirNames), h.ints(tagDirIndexes)
	if len(base) == 0 || len(idx) != len(base) {
		return
	}
	digests, flags, modes := h.strings(tagFileDigests), h.ints(tagFileFlags), h.ints(tagFileModes)
	algo := uint8(1)
	if a := h.ints(tagFileDigestAlg); len(a) == 1 && rpmAlgos[a[0]] != nil {
		algo = uint8(a[0])
	}
	for i, bn := range base {
		if int(idx[i]) >= len(dirs) {
			continue
		}
		p := path.Clean(dirs[idx[i]] + bn)
		e := entry{pkg: pkg, algo: algo}
		regular := len(modes) == len(base) && modes[i]&0o170000 == 0o100000
		e.nonreg = len(modes) == len(base) && !regular
		if len(digests) == len(base) && regular {
			e.sum = strings.ToLower(digests[i])
		}
		if len(flags) == len(base) {
			e.conffile = flags[i]&rpmFileConfig != 0
			if flags[i]&rpmFileGhost != 0 {
				e.sum = "" // ghost files are not in the payload; their content is the system's own
			}
		}
		if old, ok := db.files[p]; ok && (old.sum != "" || !old.nonreg) && e.sum == "" {
			continue // a directory or ghost entry must not hide a real file entry from another package
		}
		db.files[p] = e
	}
}

func rpmKindError(err error) string { return fmt.Sprintf("rpm (unreadable: %v)", err) }
