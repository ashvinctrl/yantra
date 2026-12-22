# Generates the rpm database fixtures used by rpm_test.go:
#   rpmdb.sqlite (+ rpmdb.sqlite-wal) and Packages.db (rpm's ndb format).
# Run from this directory: python3 gen.py
import hashlib, os, sqlite3, struct

def header(name, files):
    """files: list of (path, content-or-None for a directory, flags)."""
    dirs, base, idx, digests, flags, modes = [], [], [], [], [], []
    for p, content, fl in files:
        d, b = p.rsplit('/', 1)
        d += '/'
        if d not in dirs:
            dirs.append(d)
        idx.append(dirs.index(d)); base.append(b); flags.append(fl)
        if content is None:
            digests.append(''); modes.append(0o040755)
        else:
            digests.append(hashlib.sha256(content).hexdigest()); modes.append(0o100644)
    tags, data = [], b''
    def add(tag, typ, payload, count):
        nonlocal data
        while typ in (3, 4) and len(data) % (2 if typ == 3 else 4):
            data += b'\0'
        tags.append((tag, typ, len(data), count)); data += payload
    strs = lambda xs: b''.join(x.encode() + b'\0' for x in xs)
    add(1000, 6, name.encode() + b'\0', 1)
    add(1117, 8, strs(base), len(base))
    add(1118, 8, strs(dirs), len(dirs))
    add(1116, 4, b''.join(struct.pack('>I', i) for i in idx), len(idx))
    add(1035, 8, strs(digests), len(digests))
    add(1037, 4, b''.join(struct.pack('>I', f) for f in flags), len(flags))
    add(1030, 3, b''.join(struct.pack('>H', m) for m in modes), len(modes))
    add(5011, 4, struct.pack('>I', 8), 1)
    out = struct.pack('>II', len(tags), len(data))
    for t in tags:
        out += struct.pack('>IIII', *t)
    return out + data

coreutils = header('coreutils', [('/usr/bin', None, 0), ('/usr/bin/ls', b'ls binary\n', 0)] +
                   [('/usr/share/doc/coreutils/f%04d' % i, b'doc', 0) for i in range(300)])  # big: overflow pages
setup = header('setup', [('/etc/profile', b'profile\n', 1), ('/etc/motd', b'', 1 | 64)])  # config, ghost
late = header('late', [('/usr/bin/late', b'late\n', 0)])  # only in the WAL

for f in ('rpmdb.sqlite', 'rpmdb.sqlite-wal', 'rpmdb.sqlite-shm'):
    if os.path.exists(f):
        os.remove(f)
con = sqlite3.connect('rpmdb.sqlite')
con.execute('PRAGMA page_size=1024')
con.execute("CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
con.execute('INSERT INTO Packages (blob) VALUES (?)', (coreutils,))
con.execute('INSERT INTO Packages (blob) VALUES (?)', (setup,))
con.commit()
con.execute('PRAGMA journal_mode=WAL')
con.execute('PRAGMA wal_autocheckpoint=0')
con.execute('INSERT INTO Packages (blob) VALUES (?)', (late,))
con.commit()
# Copy the files while the connection is open so the WAL is not checkpointed.
main, wal = open('rpmdb.sqlite', 'rb').read(), open('rpmdb.sqlite-wal', 'rb').read()
con.close()
open('rpmdb.sqlite', 'wb').write(main)
open('rpmdb.sqlite-wal', 'wb').write(wal)
if os.path.exists('rpmdb.sqlite-shm'):
    os.remove('rpmdb.sqlite-shm')

# ndb: 32-byte header, 16-byte slots in the first page, blobs in 16-byte blocks.
blobs = [coreutils, setup]
page = bytearray(4096)
page[0:32] = struct.pack('<4sIIII12x', b'RpmP', 0, 1, 1, len(blobs) + 1)
body, blk = b'', 4096 // 16
for i, b in enumerate(blobs, start=1):
    rec = struct.pack('<4sIII', b'BlbS', i, 0, len(b)) + b + struct.pack('<4sII', b'BlbE', 0, len(b))
    rec += b'\0' * (-len(rec) % 16)
    struct.pack_into('<4sIII', page, 32 + 16 * (i - 1), b'Slot', i, blk, len(rec) // 16)
    body += rec; blk += len(rec) // 16
open('Packages.db', 'wb').write(bytes(page) + body)

# Berkeley DB hash file, laid out the way rpm's Packages file is: page 0 is
# the hash metadata page, page 1 a hash page of key/data pairs, and each
# header lives in a chain of overflow pages (H_OFFPAGE items).
PS = 4096
def bdb_page(pgno, nxt, entries, hf, typ, payload):
    return struct.pack('<8xIIIHHBB', pgno, 0, nxt, entries, hf, 0, typ) + payload
pages, chains = [], []
nextpg = 2
for b in blobs:
    chunks = [b[i:i + PS - 26] for i in range(0, len(b), PS - 26)]
    chains.append((nextpg, len(b), chunks)); nextpg += len(chunks)
meta = bytearray(PS)
struct.pack_into('<8xIIII', meta, 0, 0, 0x061561, 9, PS)
struct.pack_into('<I', meta, 32, nextpg - 1)
hp = bytearray(PS)
items, end = [], PS
for i, (first, total, _) in enumerate(chains, start=1):
    key = bytes([1]) + struct.pack('<I', i)          # H_KEYDATA
    data = bytes([3, 0, 0, 0]) + struct.pack('<II', first, total)  # H_OFFPAGE
    for it in (key, data):
        end -= len(it); hp[end:end + len(it)] = it; items.append(end)
hp[0:26] = struct.pack('<8xIIIHHBB', 1, 0, 0, len(items), end, 0, 13)
for i, o in enumerate(items):
    struct.pack_into('<H', hp, 26 + 2 * i, o)
out = bytes(meta) + bytes(hp)
for first, total, chunks in chains:
    for j, c in enumerate(chunks):
        nxt = first + j + 1 if j + 1 < len(chunks) else 0
        out += bdb_page(first + j, nxt, 1, len(c), 7, c).ljust(PS, b'\0')
open('Packages', 'wb').write(out)
print('ok', len(main), len(wal), 4096 + len(body), len(out))
