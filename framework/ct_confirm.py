#!/usr/bin/env python3
"""
ct_confirm.py: relational confirmation of taint reports by dual execution.

Taint tools (memcheck, ctgrind-vt) report when a secret *flows into* a branch or
an address. That over-approximates: a compiler can rewrite code so that secret
terms cancel out (e.g. pointer = base + 8*s, index = i - s). This stage runs the
same build twice with DIFFERENT secret keys and IDENTICAL public inputs, records
the executed instruction sequence and every data address inside the watched
functions (Valgrind lackey), and compares them.

  identical traces  -> REFUTED   (no observable difference at instruction/address level
                                  for these secret pairs; a taint artefact, not proof)
  different traces  -> CONFIRMED (first divergence reported: instruction and address)

KEM harness: keypair A and B, encapsulate once under pk_A, decapsulate that
same ciphertext with sk_A or sk_B (chosen by argv[1]). Implicit-rejection KEMs run
the same code path for invalid ciphertexts, so any divergence is secret-driven.
"""
import os, re, subprocess, sys, hashlib, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from targets import T

KEM_API = {
    "mlkem/pqcrystals-ref": ("crypto_kem_", "CRYPTO_", '#include "api.h"\n#include "kem.h"\n'),
    "mlkem/pqclean-clean": ("PQCLEAN_MLKEM768_CLEAN_crypto_kem_", "PQCLEAN_MLKEM768_CLEAN_CRYPTO_", '#include "api.h"\n'),
    "hqc/pqclean-clean": ("PQCLEAN_HQC128_CLEAN_crypto_kem_", "PQCLEAN_HQC128_CLEAN_CRYPTO_", '#include "api.h"\n'),
}

DRBG = '''
/* Deterministic randomness: both runs see the same keys and ciphertext. */
static uint64_t drbg_s = DRBG_SEED;
static void drbg(uint8_t *o, size_t n) {{ for (size_t i = 0; i < n; i++) {{ drbg_s ^= drbg_s << 13; drbg_s ^= drbg_s >> 7; drbg_s ^= drbg_s << 17; o[i] = (uint8_t)drbg_s; }} }}
{decl}
'''
RNG_DECL = {"pqclean": "int PQCLEAN_randombytes(uint8_t *o, size_t n) { drbg(o, n); return 0; }",
            "ref": "void randombytes(uint8_t *o, size_t n) { drbg(o, n); }"}

def kem_harness(name):
    fn, cst, inc = KEM_API[name]
    rng = DRBG.format(decl=RNG_DECL["pqclean" if "pqclean" in name else "ref"]).replace("{{", "{").replace("}}", "}")
    return f'''#include <stdint.h>
#include <stddef.h>
#include <string.h>
{inc}{rng}
int main(int argc, char **argv) {{
  static uint8_t pkA[{cst}PUBLICKEYBYTES], skA[{cst}SECRETKEYBYTES], pkB[{cst}PUBLICKEYBYTES], skB[{cst}SECRETKEYBYTES];
  static uint8_t ct[{cst}CIPHERTEXTBYTES], k1[64], k2[64];
  {fn}keypair(pkA, skA); {fn}keypair(pkB, skB);
  {fn}enc(ct, k1, pkA);
  __asm__ volatile("nop; nop; nop; nop" ::: "memory");   /* trace marker: decapsulation starts */
  {fn}dec(k2, ct, argv[1][0] == '0' ? skA : skB);
  return 0;
}}'''

SIGN_API = {
    "falcon/pqclean-clean": "PQCLEAN_FALCON512_CLEAN_",
    "mldsa/pqclean-clean": "PQCLEAN_MLDSA65_CLEAN_",
    "slhdsa/pqclean-clean": "PQCLEAN_SPHINCSSHAKE128FSIMPLE_CLEAN_",
}

def sign_harness(name):
    pre = SIGN_API[name]
    rng = DRBG.format(decl=RNG_DECL["pqclean"]).replace("{{", "{").replace("}}", "}")
    return f'''#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "api.h"
#include <valgrind/memcheck.h>
{rng}
static const uint8_t m[33] = "constant-time evidence test msg";
int main(int argc, char **argv) {{
  static uint8_t pkA[{pre}CRYPTO_PUBLICKEYBYTES], skA[{pre}CRYPTO_SECRETKEYBYTES], pkB[{pre}CRYPTO_PUBLICKEYBYTES], skB[{pre}CRYPTO_SECRETKEYBYTES];
  static uint8_t sig[{pre}CRYPTO_BYTES]; size_t sl;
  {pre}crypto_sign_keypair(pkA, skA); {pre}crypto_sign_keypair(pkB, skB);
  drbg_s = 0x0123456789ABCDEFull;          /* identical signing randomness in both runs */
  uint8_t *sk = argv[1][0] == '0' ? skA : skB;
  VALGRIND_MAKE_MEM_UNDEFINED(sk + 1, sizeof skA - 1);   /* for the memcheck pass: which sites does the secret reach */
  {pre}crypto_sign_signature(sig, &sl, m, sizeof m, sk);
  return 0;
}}'''

def site_profile(exe, which, rs, ips):
    """Per reported instruction: the set of data addresses it touched and the set of
    instructions that followed it. Robust to loops that repeat a key-dependent number of times."""
    p = subprocess.Popen(["valgrind", "--tool=lackey", "--trace-mem=yes", exe, which], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, bufsize=1 << 20)
    # per site: [address set, successor set, executions, rolling hash of successor sequence, rolling hash of address sequence]
    prof = {ip: [set(), set(), 0, 0, 0] for ip in ips}; cur = prev = None
    M = (1 << 61) - 1
    for line in p.stderr:
        if line[0] == "I":
            a = int(line[3:line.index(",")], 16)
            if prev in prof:
                q = prof[prev]; q[1].add(a); q[3] = (q[3] * 1000003 + a) % M
            prev = a; cur = prof.get(a)
            if cur is not None: cur[2] += 1
        elif cur is not None and line[:2] in (" L", " S", " M"):
            x = int(line[3:line.index(",")], 16); cur[0].add(x); cur[4] = (cur[4] * 1000003 + x) % M
    p.wait()
    return prof

def build(name, cc, flags, src_override=None, out=None):
    out = out or f"/tmp/rel_bin_{os.getpid()}"
    t = T[name]; f = flags.replace("NOVEC", "-fno-tree-vectorize" if cc == "gcc" else "-fno-vectorize").split()
    src = f"/tmp/rel_h_{os.getpid()}.c"; open(src, "w").write(sign_harness(name) if name in SIGN_API else kem_harness(name))
    srcs = [s.replace(*os.environ["TREE_SUB"].split(":")) if os.environ.get("TREE_SUB") else s for s in t["src"] if "randombytes" not in s]
    inc = [i.replace(*os.environ["TREE_SUB"].split(":")) if os.environ.get("TREE_SUB") else i for i in t["inc"]]
    seed = os.environ.get("DRBG_SEED", "0x9E3779B97F4A7C15ull")
    r = subprocess.run([cc, *f, "-g", "-w", "-no-pie", f"-DDRBG_SEED={seed}", "-o", out, src, *srcs, *[f"-I{i}" for i in inc], *[f"-D{x}" for x in t["defs"]]], capture_output=True, text=True)
    if r.returncode: raise SystemExit(r.stderr[-800:])
    return out

def ranges(exe, funcs):
    out = subprocess.run(["nm", "-S", "--defined-only", exe], capture_output=True, text=True).stdout
    rs = []
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4 and any(re.fullmatch(rf"(\w*_)?{f}", p[3]) for f in funcs):
            a = int(p[0], 16); rs.append((a, a + int(p[1], 16), p[3]))
    return rs

def trace(exe, which, rs, keep=None):
    """Stream lackey output; for every instruction inside a watched range record the
    event (insn addr, data addrs...). Returns a compact array of 64-bit event hashes,
    plus the full events for the indices in `keep` (used to report a divergence)."""
    from array import array
    p = subprocess.Popen(["valgrind", "--tool=lackey", "--trace-mem=yes", exe, which], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, bufsize=1 << 20)
    hs, cur, kept, lo_all, hi_all = array("Q"), None, {}, min(r[0] for r in rs), max(r[1] for r in rs)
    def flush():
        if cur is not None:
            hs.append(hash(tuple(cur)) & 0xFFFFFFFFFFFFFFFF)
            if keep and len(hs) - 1 in keep: kept[len(hs) - 1] = list(cur)
    for line in p.stderr:
        if line[0] == "I":
            flush(); cur = None
            a = int(line[3:line.index(",")], 16)
            if lo_all <= a < hi_all and any(lo <= a < hi for lo, hi, _ in rs): cur = [a]
        elif cur is not None and line[:2] in (" L", " S", " M"):
            cur.append(int(line[3:line.index(",")], 16))
    flush(); p.wait()
    return hs, kept

def compare(a, b, rs, exe=None):
    name = lambda x: next((n for lo, hi, n in rs if lo <= x < hi), "?")
    ha, hb = a[0], b[0]
    for i, (p_, q_) in enumerate(zip(ha, hb)):
        if p_ != q_:
            x = trace(exe, "0", rs, {i})[1][i]; y = trace(exe, "1", rs, {i})[1][i]
            kind = "control flow (different instruction executed)" if x[0] != y[0] else "data address"
            return {"verdict": "CONFIRMED", "first_divergence": {"event": i, "kind": kind, "function": name(x[0]),
                    "run_A": [hex(v) for v in x], "run_B": [hex(v) for v in y]}, "events_A": len(ha), "events_B": len(hb)}
    if len(ha) != len(hb):
        return {"verdict": "CONFIRMED", "first_divergence": {"event": min(len(ha), len(hb)), "kind": "trace length (different number of events)"}, "events_A": len(ha), "events_B": len(hb)}
    return {"verdict": "REFUTED", "events_compared": len(ha), "digest": hashlib.sha256(ha.tobytes()).hexdigest()[:16]}

def site_mode(name, cc, flags, funcs):
    """For each instruction in the watched functions that a secret reaches (per memcheck),
    compare its address set and successor set across the two keys."""
    exe = build(name, cc, flags)
    rs = ranges(exe, funcs)
    out = subprocess.run(["valgrind", "--error-limit=no", exe, "0"], capture_output=True, text=True).stderr
    ips = sorted({int(x, 16) for x in re.findall(r"(?:Conditional jump[^\n]*|Use of uninitialised value of size \d+)\n==\d+==    at 0x([0-9A-F]+):", out)})
    ips = [i for i in ips if any(lo <= i < hi for lo, hi, _ in rs)]
    A, B = site_profile(exe, "0", rs, ips), site_profile(exe, "1", rs, ips)
    sites = []
    for ip in ips:
        a, b = A[ip], B[ip]
        sites.append({"ip": hex(ip), "function": next(n for lo, hi, n in rs if lo <= ip < hi),
                      "executions": [a[2], b[2]],
                      "addresses_differ": a[0] != b[0], "successors_differ": a[1] != b[1],
                      "outcome_sequence_differs": (a[3] != b[3]) if a[2] == b[2] else None,
                      "address_sequence_differs": (a[4] != b[4]) if a[2] == b[2] else None,
                      "addr_count": [len(a[0]), len(b[0])], "successors": [sorted(map(hex, a[1])), sorted(map(hex, b[1]))]})
    return {"target": name, "build": f"{cc} {flags}", "mode": "per-site", "sites": sites}

if __name__ == "__main__":
    if sys.argv[1] == "--sites":
        print(json.dumps(site_mode(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5].split(",")), indent=1)); sys.exit()
    name, cc, flags, funcs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split(",")
    exe = build(name, cc, flags)
    rs = ranges(exe, funcs)
    A, B = trace(exe, "0", rs), trace(exe, "1", rs)
    res = {"target": name, "build": f"{cc} {flags}", "watched": [n for *_, n in rs]} | compare(A, B, rs, exe)
    print(json.dumps(res, indent=1))
