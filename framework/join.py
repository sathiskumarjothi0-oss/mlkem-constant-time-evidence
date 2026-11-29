#!/usr/bin/env python3
"""Join: functions where secret data reaches a widening multiply (ctgrind-vt, host)
   x functions containing forbidden long-multiply/divide instructions on the target core.
   Output: candidate timing-leak sites for that core."""
import csv, re, sys, collections
core = sys.argv[1] if len(sys.argv) > 1 else "cortex-m3"
norm = lambda f: re.sub(r'^(pqcrystals_[a-z0-9]+_ref_|PQCLEAN_[A-Z0-9]+_CLEAN_|PQCP_\w+?_|mld_|mlk_)', '', f).split('.')[0]
taint = collections.defaultdict(set)
for r in csv.DictReader(open("results.csv")):
    for s in filter(None, (r["ct_mull_vartime_sites"] + "; " + r["ct_default_vartime_sites"]).split("; ")):
        taint[r["target"]].add(norm(s.split("(")[0]))
isa = collections.defaultdict(lambda: collections.defaultdict(set))
for r in csv.DictReader(open(f"isa_{core}.csv")):
    isa[r["target"]][norm(r["function"])].add(f'{r["insn"]}@{r["opt"]}')
out = []
for t in sorted(set(taint) | set(isa)):
    for fn, ins in sorted(isa[t].items()):
        out.append(dict(target=t, function=fn, target_insns=" ".join(sorted(ins)),
                        secret_operand_seen_on_host="yes" if fn in taint[t] else "no"))
w = csv.DictWriter(open(f"join_{core}.csv", "w", newline=""), fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
for o in out:
    if o["secret_operand_seen_on_host"] == "yes":
        print(f'CANDIDATE {o["target"]:22s} {o["function"]:32s} {o["target_insns"]}')
print(f"{core}: {sum(o['secret_operand_seen_on_host']=='yes' for o in out)} candidate functions, {sum(o['secret_operand_seen_on_host']=='no' for o in out)} functions with forbidden insns but no secret operand seen")
