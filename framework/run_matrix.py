#!/usr/bin/env python3
"""Run 9 PQC implementations x {gcc,clang} x 6 flag sets under stock memcheck,
ctgrind-vt default (div,fdiv,sqrt) and ctgrind-vt mull. Writes results.csv."""
import sys, os, re, csv, subprocess, itertools
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from targets import T
V = os.environ.get("CTGRIND", "/opt/ctgrind/bin/valgrind")
FLAGS = ["-O0", "-O1", "-O2", "-O3", "-Os", "-O2 NOVEC"]
MODES = {"stock": ["--error-limit=no"], "ct_default": ["--error-limit=no","--ct-vartime=default"], "ct_mull": ["--error-limit=no","--ct-vartime=mull"]}
os.makedirs("mbin", exist_ok=True)

def one(job):
    name, cc, fl = job
    t = T[name]; tag = f"{name.replace('/','__')}__{cc}__{fl.replace(' ','_')}"
    f = fl.replace("NOVEC", "-fno-tree-vectorize" if cc == "gcc" else "-fno-vectorize").split()
    exe = f"mbin/{tag}"
    r = subprocess.run([cc, *f, "-g", "-w", "-o", exe, f"harnesses/{name.replace('/','__')}.c", *t["src"],
                        *[f"-I{i}" for i in t["inc"]], *[f"-D{x}" for x in t["defs"]]], capture_output=True, text=True)
    row = dict(target=name, alg=t["alg"], cc=cc, flags=fl.replace("NOVEC", "novec"))
    if r.returncode:
        row["status"] = "build-fail"; return row
    row["status"] = "ok"
    for m, a in MODES.items():
        v = subprocess.run([V, *a, exe], capture_output=True, text=True, timeout=1800)
        e = re.search(r"ERROR SUMMARY: (\d+) errors from (\d+)", v.stderr)
        row[f"{m}_errors"], row[f"{m}_contexts"] = e.group(1), e.group(2)
        row[f"{m}_vartime_contexts"] = len(re.findall(r"Variable-time [^\n]*depends", v.stderr))
        if m != "stock":
            fns = sorted(set(re.findall(r"Variable-time [^\n]*?depends[^\n]*\n==\d+==    at 0x[0-9A-F]+: ([A-Za-z0-9_.]+) \(([^)]*)\)", v.stderr)))
            row[f"{m}_vartime_sites"] = "; ".join(f"{fn}({loc})" for fn, loc in fns)
    if v.returncode not in (0,): row["status"] = f"rc={v.returncode}"
    return row

jobs = list(itertools.product(T.keys(), ["gcc", "clang"], FLAGS))
with ThreadPoolExecutor(max_workers=int(os.environ.get("J", os.cpu_count()))) as ex:
    rows = list(ex.map(one, jobs))
cols = ["target","alg","cc","flags","status"] + [f"{m}_{k}" for m in MODES for k in ("errors","contexts","vartime_contexts")] + ["ct_default_vartime_sites","ct_mull_vartime_sites"]
with open(sys.argv[1] if len(sys.argv) > 1 else "results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore"); w.writeheader(); [w.writerow(r) for r in rows]
print("done", len(rows))
