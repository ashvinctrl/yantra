package pkgdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// A minimal, read-only SQLite reader: enough to walk one table's B-tree and
// decode its records, which is all the rpm database needs. It follows
// committed frames in the write-ahead log so a live database that has not
// been checkpointed reads the same as sqlite would read it. Every offset is
// bounds-checked: the file comes from the system being examined.

type sqliteDB struct {
	data     []byte
	pageSize int
	usable   int
	wal      map[uint32][]byte // page number -> latest committed copy
}

func openSQLite(main, wal []byte) (*sqliteDB, error) {
	if len(main) < 100 || string(main[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("not an SQLite 3 database")
	}
	ps := int(binary.BigEndian.Uint16(main[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps&(ps-1) != 0 {
		return nil, fmt.Errorf("bad page size %d", ps)
	}
	db := &sqliteDB{data: main, pageSize: ps, usable: ps - int(main[20])}
	db.readWAL(wal)
	return db, nil
}

// readWAL keeps, for each page, the copy from the last frame of the last
// complete transaction whose salts match the WAL header.
func (db *sqliteDB) readWAL(wal []byte) {
	if len(wal) < 32 {
		return
	}
	magic := binary.BigEndian.Uint32(wal[0:4])
	if magic != 0x377f0682 && magic != 0x377f0683 {
		return
	}
	if int(binary.BigEndian.Uint32(wal[8:12])) != db.pageSize {
		return
	}
	salt1, salt2 := binary.BigEndian.Uint32(wal[16:20]), binary.BigEndian.Uint32(wal[20:24])
	committed := map[uint32][]byte{}
	pending := map[uint32][]byte{}
	for off := 32; off+24+db.pageSize <= len(wal); off += 24 + db.pageSize {
		h := wal[off : off+24]
		if binary.BigEndian.Uint32(h[8:12]) != salt1 || binary.BigEndian.Uint32(h[12:16]) != salt2 {
			break
		}
		pg := binary.BigEndian.Uint32(h[0:4])
		pending[pg] = wal[off+24 : off+24+db.pageSize]
		if binary.BigEndian.Uint32(h[4:8]) != 0 { // commit frame
			for k, v := range pending {
				committed[k] = v
			}
			pending = map[uint32][]byte{}
		}
	}
	if len(committed) > 0 {
		db.wal = committed
	}
}

func (db *sqliteDB) page(n uint32) ([]byte, error) {
	if p, ok := db.wal[n]; ok {
		return p, nil
	}
	start := int64(n-1) * int64(db.pageSize)
	if n == 0 || start+int64(db.pageSize) > int64(len(db.data)) {
		return nil, fmt.Errorf("page %d out of range", n)
	}
	return db.data[start : start+int64(db.pageSize)], nil
}

// varint decodes SQLite's big-endian base-128 integer.
func varint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9 && i < len(b); i++ {
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// scanTable calls fn with the decoded columns of every row of the table
// whose B-tree starts at root.
func (db *sqliteDB) scanTable(root uint32, fn func(cols []any)) error {
	seen := map[uint32]bool{}
	var walk func(n uint32, depth int) error
	walk = func(n uint32, depth int) error {
		if depth > 32 || seen[n] {
			return errors.New("b-tree loop")
		}
		seen[n] = true
		pg, err := db.page(n)
		if err != nil {
			return err
		}
		hdr := 0
		if n == 1 {
			hdr = 100
		}
		if hdr+8 > len(pg) {
			return errors.New("short page")
		}
		kind := pg[hdr]
		cells := int(binary.BigEndian.Uint16(pg[hdr+3 : hdr+5]))
		ptrs := hdr + 8
		if kind == 0x05 {
			ptrs = hdr + 12
		}
		if ptrs+2*cells > len(pg) {
			return errors.New("bad cell count")
		}
		for i := 0; i < cells; i++ {
			off := int(binary.BigEndian.Uint16(pg[ptrs+2*i:]))
			if off >= len(pg) {
				return errors.New("bad cell offset")
			}
			switch kind {
			case 0x05: // interior table page: child page, rowid
				if off+4 > len(pg) {
					return errors.New("bad cell")
				}
				if err := walk(binary.BigEndian.Uint32(pg[off:]), depth+1); err != nil {
					return err
				}
			case 0x0d: // leaf table page: payload size, rowid, payload
				payload, err := db.payload(pg, off)
				if err != nil {
					return err
				}
				cols, err := decodeRecord(payload)
				if err != nil {
					return err
				}
				fn(cols)
			default:
				return fmt.Errorf("unexpected page type %#x", kind)
			}
		}
		if kind == 0x05 {
			return walk(binary.BigEndian.Uint32(pg[hdr+8:]), depth+1)
		}
		return nil
	}
	return walk(root, 0)
}

func (db *sqliteDB) payload(pg []byte, off int) ([]byte, error) {
	size, n1 := varint(pg[off:])
	if n1 == 0 {
		return nil, errors.New("bad varint")
	}
	_, n2 := varint(pg[off+n1:])
	if n2 == 0 {
		return nil, errors.New("bad varint")
	}
	// A record cannot be larger than the database holding it; checking
	// that first keeps a crafted size from forcing a huge allocation.
	if size > uint64(len(db.data)+len(db.wal)*db.pageSize) {
		return nil, errors.New("payload larger than the database")
	}
	p := int(size)
	start := off + n1 + n2
	u := db.usable
	x := u - 35
	local := p
	if p > x {
		m := (u-12)*32/255 - 23
		k := m + (p-m)%(u-4)
		local = m
		if k <= x {
			local = k
		}
	}
	if start+local > len(pg) {
		return nil, errors.New("cell overflows page")
	}
	out := make([]byte, 0, p)
	out = append(out, pg[start:start+local]...)
	if local == p {
		return out, nil
	}
	if start+local+4 > len(pg) {
		return nil, errors.New("missing overflow pointer")
	}
	next := binary.BigEndian.Uint32(pg[start+local:])
	maxHops := len(db.data)/db.pageSize + len(db.wal)
	for hops := 0; len(out) < p; hops++ {
		if next == 0 || hops > maxHops {
			return nil, errors.New("overflow chain ends early")
		}
		op, err := db.page(next)
		if err != nil {
			return nil, err
		}
		next = binary.BigEndian.Uint32(op[0:4])
		take := u - 4
		if rem := p - len(out); rem < take {
			take = rem
		}
		if 4+take > len(op) {
			return nil, errors.New("short overflow page")
		}
		out = append(out, op[4:4+take]...)
	}
	return out, nil
}

// decodeRecord returns nil, int64, float (as raw bits), []byte or string
// per column.
func decodeRecord(b []byte) ([]any, error) {
	hlen, n := varint(b)
	if n == 0 || hlen > uint64(len(b)) {
		return nil, errors.New("bad record header")
	}
	var types []uint64
	for pos := n; pos < int(hlen); {
		t, k := varint(b[pos:])
		if k == 0 {
			return nil, errors.New("bad serial type")
		}
		types = append(types, t)
		pos += k
	}
	body := b[hlen:]
	var cols []any
	for _, t := range types {
		var size int
		switch {
		case t == 0 || t == 8 || t == 9:
			size = 0
		case t >= 1 && t <= 4:
			size = int(t)
		case t == 5:
			size = 6
		case t == 6 || t == 7:
			size = 8
		case t >= 12:
			size = int((t - 12) / 2)
		default:
			return nil, errors.New("reserved serial type")
		}
		if size > len(body) {
			return nil, errors.New("record body too short")
		}
		v := body[:size]
		body = body[size:]
		switch {
		case t == 0:
			cols = append(cols, nil)
		case t == 8:
			cols = append(cols, int64(0))
		case t == 9:
			cols = append(cols, int64(1))
		case t <= 6:
			var x int64
			for _, c := range v {
				x = x<<8 | int64(c)
			}
			if size > 0 && v[0]&0x80 != 0 && size < 8 {
				x -= 1 << (8 * uint(size))
			}
			cols = append(cols, x)
		case t == 7:
			cols = append(cols, binary.BigEndian.Uint64(v))
		case t%2 == 0:
			cols = append(cols, v)
		default:
			cols = append(cols, string(v))
		}
	}
	return cols, nil
}

// tableRoot finds a table's root page in sqlite_schema.
func (db *sqliteDB) tableRoot(name string) (uint32, error) {
	var root uint32
	err := db.scanTable(1, func(cols []any) {
		if len(cols) < 4 {
			return
		}
		typ, _ := cols[0].(string)
		n, _ := cols[1].(string)
		r, _ := cols[3].(int64)
		if typ == "table" && strings.EqualFold(n, name) && r > 0 {
			root = uint32(r)
		}
	})
	if err != nil {
		return 0, err
	}
	if root == 0 {
		return 0, fmt.Errorf("table %s not found", name)
	}
	return root, nil
}
