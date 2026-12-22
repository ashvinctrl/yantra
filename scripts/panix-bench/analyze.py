"""Classify each PANIX step from the bench output directory.

For step n: files PANIX wrote (files-NNN*.txt), the scan after it (sNNN.json)
and the scan before it. A finding counts for the step if it is new, or its
content (entry, severity, reasons, file hashes) changed, and it is at low or
above. Usage: python3 analyze.py BENCH_DIR
"""
import glob, json, os, re, sys

D = sys.argv[1]
sev = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
techs = open(os.path.join(D, "techniques.txt")).read().split()


def load(n):
    p = os.path.join(D, "s%03d.json" % n)
    if not os.path.exists(p):
        return None
    r = json.load(open(p))
    out = {}
    for f in r["findings"]:
        shas = [(f.get("file") or {}).get("sha256", "")] + [t.get("sha256", "") for t in f.get("targets") or []]
        key = (f["entry"] if "entry" in f else "", f["severity"], tuple(f.get("reasons") or []), tuple(shas))
        out[f["id"]] = (key, f)
    return out


def step_files(n, t):
    p = os.path.join(D, "files-%03d%s.txt" % (n, t))
    return [l for l in open(p).read().split("\n") if l] if os.path.exists(p) else []


def step_exit(n, t):
    p = os.path.join(D, "log-%03d%s.txt" % (n, t))
    if not os.path.exists(p):
        return None, ""
    txt = open(p, errors="replace").read()
    m = re.search(r"exit=(\d+)\s*$", txt)
    return (int(m.group(1)) if m else None), txt


prev = load(0)
rows = []
for i, t in enumerate(techs, start=1):
    cur = load(i)
    files = step_files(i, t)
    code, log = step_exit(i, t)
    if cur is None:
        rows.append((i, t, "no-scan", files, [], code, log))
        continue
    hits = []
    for fid, (key, f) in cur.items():
        if sev[f["severity"]] < 1:
            continue
        if fid not in prev or prev[fid][0] != key:
            hits.append(f)
    if hits:
        status = "detected"
    elif not files:
        status = "not-installed"
    else:
        status = "missed"
    rows.append((i, t, status, files, hits, code, log))
    prev = cur

counts = {}
for i, t, status, files, hits, code, log in rows:
    counts[status] = counts.get(status, 0) + 1
    best = max((sev[h["severity"]] for h in hits), default=-1)
    bestname = [k for k, v in sev.items() if v == best][0] if hits else "-"
    print(f"{i:3} {t:26} {status:14} exit={code} files={len(files):3} best={bestname}")
    if "-v" in sys.argv[2:]:
        for f in files[:8]:
            print("        wrote", f)
        for h in sorted(hits, key=lambda h: -sev[h["severity"]])[:5]:
            print(f"        {h['severity']:8} {h['check']:10} {h['path']} | {h['title']}")
        if status != "detected":
            tail = [l for l in log.strip().split("\n") if l.strip()][-4:]
            for l in tail:
                print("        log:", l[:200])
print(counts)
