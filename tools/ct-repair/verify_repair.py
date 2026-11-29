#!/usr/bin/env python3
"""
verify_repair.py: trust-but-verify gate for AI-proposed constant-time rewrites.

An AI (or a human) proposes a replacement for a function the checker flagged.
Nothing is accepted on the AI's word. The candidate must pass three independent gates:

  1. Equivalence: identical output to the reference for EVERY input in the
     domain (exhaustive; the domains here are small enough to enumerate).
  2. ctgrind-vt:  with its inputs marked secret, the candidate must produce
     0 reports under the chosen leakage model (branches, addresses, and the
     variable-time operation classes of that model).
  3. Target ISA:  the candidate is cross-compiled for the target core and its
     machine code is scanned for the instructions that model forbids.

Usage:
  verify_repair.py --ref examples/compress11_ref.c:ref_compress11 \
                   --cand examples/compress11_candidate.c:cand_compress11 \
                   --domain -1664:1664 --model cortex-m3
"""
import argparse, json, os, re, subprocess, sys, tempfile

# Leakage models: which ctgrind-vt classes and which target instructions are forbidden.
# Sources for the Cortex-M3 entry: ARM Cortex-M3 TRM (UMULL/SMULL 3-5 cycles,
# UMLAL/SMLAL 4-7 cycles, early termination); UDIV/SDIV 2-12 cycles.
MODELS = {
    "x86-64-generic": {"ctgrind": "div,fdiv,sqrt", "cc": None, "forbid": []},
    "cortex-m3": {"ctgrind": "div,mull",
                  "cc": ["arm-none-eabi-gcc", "-mcpu=cortex-m3", "-mthumb"],
                  "forbid": ["umull", "smull", "umlal", "smlal", "udiv", "sdiv"]},
    "cortex-m4": {"ctgrind": "div",
                  "cc": ["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb"],
                  "forbid": ["udiv", "sdiv"]},
}
VALGRIND = os.environ.get("CTGRIND", "/opt/ctgrind/bin/valgrind")


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def split(spec):
    path, fn = spec.split(":")
    return os.path.abspath(path), fn


def gate_equivalence(ref, cand, lo, hi, work):
    (rp, rf), (cp, cf) = ref, cand
    src = f'''#include <stdio.h>
#include <stdint.h>
uint16_t {rf}(int16_t); uint16_t {cf}(int16_t);
int main(void){{ long bad=0, n=0; long first=0x7fffffff;
  for (long x={lo}; x<={hi}; x++) {{ n++; if ({rf}((int16_t)x)!={cf}((int16_t)x)) {{ if(!bad) first=x; bad++; }} }}
  printf("%ld %ld %ld\\n", n, bad, first); return 0; }}'''
    m = os.path.join(work, "eq.c"); open(m, "w").write(src)
    exe = os.path.join(work, "eq")
    r = sh(["gcc", "-O2", m, rp, cp, "-o", exe])
    if r.returncode: return {"pass": False, "error": r.stderr[-800:]}
    n, bad, first = map(int, sh([exe]).stdout.split())
    out = {"pass": bad == 0, "inputs_checked": n, "mismatches": bad}
    if bad: out["first_mismatch_input"] = first
    return out


def gate_ctgrind(fnspec, model, work):
    path, fn = fnspec
    src = f'''#include <stdint.h>
#include <valgrind/memcheck.h>
uint16_t {fn}(int16_t);
int main(void){{ volatile uint16_t sink=0;
  for (int i=0;i<64;i++) {{ int16_t s=(int16_t)(i*97-1600);
    VALGRIND_MAKE_MEM_UNDEFINED(&s, sizeof s);      /* the input is secret */
    uint16_t o={fn}(s); VALGRIND_MAKE_MEM_DEFINED(&o, sizeof o); sink^=o; }}
  return 0; }}'''
    m = os.path.join(work, "ct.c"); open(m, "w").write(src)
    exe = os.path.join(work, "ct")
    r = sh(["gcc", "-O2", "-g", m, path, "-o", exe])
    if r.returncode: return {"pass": False, "error": r.stderr[-800:]}
    r = sh([VALGRIND, f"--ct-vartime={MODELS[model]['ctgrind']}", exe])
    errs = int(re.search(r"ERROR SUMMARY: (\d+)", r.stderr).group(1))
    kinds = sorted(set(re.findall(r"(Variable-time [^\n]*?|Conditional jump[^\n]*?|Use of uninitialised[^\n]*?) depends", r.stderr)))
    return {"pass": errs == 0, "model_classes": MODELS[model]["ctgrind"], "reports": errs, "kinds": kinds}


def gate_isa(fnspec, model, work):
    cc = MODELS[model]["cc"]
    if not cc: return {"pass": True, "skipped": "host ISA covered by ctgrind gate"}
    path, fn = fnspec
    res = {}
    for opt in ["-O0", "-O2", "-Os", "-O3"]:
        o = os.path.join(work, f"isa{opt}.o")
        r = sh(cc + [opt, "-c", path, "-o", o])
        if r.returncode: return {"pass": False, "error": r.stderr[-800:]}
        d = sh(["arm-none-eabi-objdump", "-d", "--no-show-raw-insn", o]).stdout
        body = re.search(rf"<{fn}>:\n(.*?)(?:\n\n|\Z)", d, re.S).group(1)
        found = sorted({m for m in re.findall(r"\t([a-z]+)", body) if m.rstrip("s") in MODELS[model]["forbid"] or m in MODELS[model]["forbid"]})
        res[opt] = found
    return {"pass": all(not v for v in res.values()), "compiler": " ".join(cc), "forbidden": MODELS[model]["forbid"], "found_per_opt": res}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", required=True); ap.add_argument("--cand", required=True)
    ap.add_argument("--domain", default="-1664:1664"); ap.add_argument("--model", default="cortex-m3", choices=MODELS)
    a = ap.parse_args()
    lo, hi = map(int, a.domain.split(":"))
    ref, cand = split(a.ref), split(a.cand)
    with tempfile.TemporaryDirectory() as w:
        report = {
            "model": a.model,
            "reference": {"ctgrind": gate_ctgrind(ref, a.model, w), "isa": gate_isa(ref, a.model, w)},
            "candidate": {"equivalence": gate_equivalence(ref, cand, lo, hi, w),
                          "ctgrind": gate_ctgrind(cand, a.model, w),
                          "isa": gate_isa(cand, a.model, w)},
        }
    c = report["candidate"]
    report["verdict"] = "ACCEPT" if all(g["pass"] for g in c.values()) else "REJECT"
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["verdict"] == "ACCEPT" else 1)


if __name__ == "__main__":
    main()
