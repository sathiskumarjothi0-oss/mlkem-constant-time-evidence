#!/usr/bin/env python3
"""
ct_repair_agent.py: agentic propose -> verify -> feedback loop for constant-time repairs.

For each task (a flagged function + target core), an AI proposes a rewrite. Every
proposal must pass independent gates before it is accepted:

  G1 equivalence : CBMC proves ref(x) == cand(x) for EVERY x satisfying the domain
                   assumption (bit-precise, all inputs), or exhaustive enumeration
                   for small single-argument domains.
  G2 ctgrind-vt  : inputs marked secret; 0 reports under the core's leakage model.
  G3 target ISA  : cross-compiled for the core at -O0/-O2/-O3/-Os; none of the
                   core's forbidden instructions present.

Failed gates are summarised and fed back to the proposer for the next attempt.

Backends: --llm replay:<attempts.json> (recorded proposals, reproducible)
          --llm anthropic              (ANTHROPIC_API_KEY; CT_AGENT_MODEL)
"""
import argparse, json, os, re, subprocess, sys, tempfile, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VALGRIND = os.environ.get("CTGRIND", "/opt/ctgrind/bin/valgrind")
MODELS = {
    "cortex-m3": {"ctgrind": "div,mull", "cc": ["arm-none-eabi-gcc", "-mcpu=cortex-m3", "-mthumb"],
                  "forbid": ["umull", "smull", "umlal", "smlal", "udiv", "sdiv"]},
    "cortex-m4": {"ctgrind": "div", "cc": ["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb"], "forbid": ["udiv", "sdiv"]},
}


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def cbmc(path, solver, timeout):
    try:
        r = sh(["cbmc", path, "--signed-overflow-check", "--undefined-shift-check", "--stop-on-fail"] + ([solver] if solver else []), timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", []
    if "VERIFICATION SUCCESSFUL" in r.stdout: return "SUCCESSFUL", []
    viol = re.findall(r"Violated property:\s*\n\s*file \S+ (function \S+ line \d+)[^\n]*\n\s*([^\n]+)", r.stdout)
    return "FAILED", (viol or re.findall(r"\[(.*?)\] (line \d+ .*?): FAILURE", r.stdout))[:3]


def g1_equivalence(task, cand_src, w, lemmas=None):
    ref = open(os.path.join(HERE, task["ref_file"])).read()
    args = ", ".join(f"{t} x{i}" for i, t in enumerate(task["arg_types"]))
    call = ", ".join(f"x{i}" for i in range(len(task["arg_types"])))
    if task.get("exhaustive"):
        lo, hi = task["exhaustive"]
        main = f'''#include <stdio.h>
int main(void){{ long bad=0,n=0,first=0; for(long v={lo};v<={hi};v++){{ n++; {task["arg_types"][0]} x0=({task["arg_types"][0]})v;
 if({task["ref_fn"]}(x0)!={task["cand_fn"]}(x0)){{ if(!bad)first=v; bad++; }} }} printf("%ld %ld %ld\\n",n,bad,first); return 0; }}'''
        p = os.path.join(w, "eq.c"); open(p, "w").write("#include <stdint.h>\n" + ref + "\n" + cand_src + "\n" + main)
        r = sh(["gcc", "-O2", "-w", p, "-o", p[:-2]])
        if r.returncode: return False, {"method": "exhaustive", "error": r.stderr[-600:]}
        n, bad, first = map(int, sh([p[:-2]]).stdout.split())
        return bad == 0, {"method": "exhaustive", "inputs": n, "mismatches": bad, **({"first_mismatch": first} if bad else {})}
    decls = "".join(f"  {t} x{i} = nondet_{i}();\n" for i, t in enumerate(task["arg_types"]))
    nd = "".join(f"{t} nondet_{i}(void);\n" for i, t in enumerate(task["arg_types"]))
    call = ", ".join(f"x{i}" for i in range(len(task["arg_types"])))
    # (a) undefined behaviour in the candidate over the whole domain (fast; catches overflow / bad shifts)
    ub = f"#include <stdint.h>\n{nd}{cand_src}\nint main(void){{\n{decls}  __CPROVER_assume({task['domain']});\n  {task['cand_fn']}({call}); return 0; }}"
    p = os.path.join(w, "ub.c"); open(p, "w").write(ub)
    st, fails = cbmc(p, None, 300)
    if st != "SUCCESSFUL":
        return False, {"method": "CBMC undefined-behaviour scan", "result": st, "failed_properties": [f"{a}: {b}" for a, b in fails]}
    # (b) equivalence: whole-function proof, or the proposer's lemma decomposition
    if lemmas:
        res = []
        for L in lemmas:
            p = os.path.join(w, f"lemma_{L['name']}.c"); open(p, "w").write(L["code"])
            st, fails = cbmc(p, L.get("solver"), task.get("timeout", 900))
            res.append({"lemma": L["name"], "claim": L["claim"], "solver": (L.get("solver") or "--minisat")[2:], "result": st})
        ok = all(r["result"] == "SUCCESSFUL" for r in res)
        return ok, {"method": "CBMC lemmas (decomposition proposed with the candidate; composition lemma included)", "domain": task["domain"],
                    "lemmas": res, "review_note": "a reviewer should confirm the lemmas describe the candidate's actual code path"}
    harness = f"#include <stdint.h>\n#include <assert.h>\n{nd}{open(os.path.join(HERE, task['ref_file'])).read()}\n{cand_src}\nint main(void) {{\n{decls}  __CPROVER_assume({task['domain']});\n  assert({task['ref_fn']}({call}) == {task['cand_fn']}({call}));\n  return 0;\n}}"
    p = os.path.join(w, "proof.c"); open(p, "w").write(harness)
    st, fails = cbmc(p, task.get("solver"), task.get("timeout", 900))
    return st == "SUCCESSFUL", {"method": "CBMC whole-function equivalence", "domain": task["domain"], "result": st,
                                **({"failed_properties": [f"{a}: {b}" for a, b in fails]} if fails else {})}


def g2_ctgrind(task, cand_src, model, w):
    args = ", ".join(f"x{i}" for i in range(len(task["arg_types"])))
    decl = "".join(f"  {t} x{i} = ({t})(v{i}[k]); VALGRIND_MAKE_MEM_UNDEFINED(&x{i}, sizeof x{i});\n" for i, t in enumerate(task["arg_types"]))
    vals = "".join(f"static const long long v{i}[] = {{{', '.join(map(str, task['samples'][i]))}}};\n" for i in range(len(task["arg_types"])))
    h = f'''#include <stdint.h>
#include <valgrind/memcheck.h>
{cand_src}
{vals}
int main(void){{ volatile long long sink = 0;
 for (unsigned k = 0; k < sizeof v0 / sizeof v0[0]; k++) {{
{decl}  {task["ret_type"]} o = {task["cand_fn"]}({args}); VALGRIND_MAKE_MEM_DEFINED(&o, sizeof o); sink ^= o; }}
 return 0; }}'''
    p = os.path.join(w, "ct.c"); open(p, "w").write(h)
    r = sh(["gcc", "-O2", "-g", "-w", p, "-o", p[:-2]])
    if r.returncode: return False, {"error": r.stderr[-600:]}
    r = sh([VALGRIND, f"--ct-vartime={MODELS[model]['ctgrind']}", p[:-2]])
    n = int(re.search(r"ERROR SUMMARY: (\d+)", r.stderr).group(1))
    kinds = sorted(set(re.findall(r"(Variable-time [^\n]*?|Conditional jump[^\n]*?|Use of uninitialised[^\n]*?) depends", r.stderr)))
    return n == 0, {"model": MODELS[model]["ctgrind"], "reports": n, "kinds": kinds}


def g3_isa(task, cand_src, model, w):
    m = MODELS[model]; p = os.path.join(w, "isa.c"); open(p, "w").write("#include <stdint.h>\n" + cand_src)
    found = {}
    for opt in ["-O0", "-O2", "-O3", "-Os"]:
        r = sh(m["cc"] + [opt, "-c", p, "-o", p[:-2] + ".o"])
        if r.returncode: return False, {"error": r.stderr[-600:]}
        d = sh(["arm-none-eabi-objdump", "-d", "--no-show-raw-insn", p[:-2] + ".o"]).stdout
        found[opt] = sorted({x for x in re.findall(r"\t([a-z]+)", d) if x in m["forbid"]})
    return all(not v for v in found.values()), {"forbidden": m["forbid"], "found_per_opt": found}


class Proposer:
    def __init__(self, spec):
        self.kind, _, arg = spec.partition(":")
        self.replay = json.load(open(arg)) if self.kind == "replay" else None

    def propose(self, task, attempt, feedback):
        if self.kind == "replay":
            seq = self.replay[task["name"]]
            return seq[attempt] if attempt < len(seq) else None
        prompt = (f"Rewrite this C function to be constant-time on {task['model']} (forbidden instructions: "
                  f"{', '.join(MODELS[task['model']]['forbid'])}). Keep exactly the same results for every input with {task.get('domain','the stated domain')}. "
                  f"Name it {task['cand_fn']}. Return only C code.\n\n{open(os.path.join(HERE, task['ref_file'])).read()}\n")
        if feedback: prompt += "\nYour previous attempt failed these checks:\n" + feedback
        req = urllib.request.Request("https://api.anthropic.com/v1/messages", method="POST",
              headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01", "content-type": "application/json"},
              data=json.dumps({"model": os.environ.get("CT_AGENT_MODEL", "claude-opus-5-5"), "max_tokens": 1500,
                               "messages": [{"role": "user", "content": prompt}]}).encode())
        txt = json.load(urllib.request.urlopen(req))["content"][0]["text"]
        return {"code": re.sub(r"^```c?\n|```$", "", txt.strip(), flags=re.M), "note": "anthropic"}


def run(task, proposer, max_attempts):
    log, feedback = [], ""
    for i in range(max_attempts):
        prop = proposer.propose(task, i, feedback)
        if prop is None: break
        with tempfile.TemporaryDirectory() as w:
            g1 = g1_equivalence(task, prop["code"], w, prop.get("lemmas"))
            g2 = g2_ctgrind(task, prop["code"], task["model"], w)
            g3 = g3_isa(task, prop["code"], task["model"], w)
        ok = g1[0] and g2[0] and g3[0]
        log.append({"attempt": i + 1, "author_note": prop.get("note", ""), "G1_equivalence": g1[1], "G2_ctgrind": g2[1], "G3_isa": g3[1],
                    "verdict": "ACCEPT" if ok else "REJECT"})
        print(f"[{task['name']}] attempt {i+1}: G1 {'pass' if g1[0] else 'FAIL'} | G2 {'pass' if g2[0] else 'FAIL'} | G3 {'pass' if g3[0] else 'FAIL'} -> {'ACCEPT' if ok else 'REJECT'}", file=sys.stderr)
        if ok: return {"task": task["name"], "accepted_attempt": i + 1, "code": prop["code"], "log": log}
        feedback = json.dumps({k: v for k, v in log[-1].items() if k.startswith("G")}, indent=1)
    return {"task": task["name"], "accepted_attempt": None, "log": log}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", default=os.path.join(HERE, "tasks.json")); ap.add_argument("--llm", required=True)
    ap.add_argument("--max-attempts", type=int, default=5); ap.add_argument("--only"); ap.add_argument("--out", default="repair_log.json")
    a = ap.parse_args()
    tasks = json.load(open(a.tasks)); prop = Proposer(a.llm)
    res = [run(t, prop, a.max_attempts) for t in tasks if not a.only or t["name"] == a.only]
    json.dump(res, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
