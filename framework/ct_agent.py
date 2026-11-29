#!/usr/bin/env python3
"""
ct-agent: agentic triage for constant-time reports.

Deterministic stages (no AI, always run):
  1. cluster      run every build under ctgrind-vt, group reports by (kind, source line)
  2. differential which compilers/flags produce each cluster  -> compiler-induced?
  3. attribution  re-run with ONE secret component marked at a time -> which secret
                  (e.g. SK.seed vs SK.prf, s1 vs t0) reaches each site
  4. declass      extract the library's own declassification points + their rationale
AI stages (pluggable backend; every verdict carries its evidence level):
  5. triage       classify each cluster into the taxonomy below, citing stage 1-4 facts
  6. audit        check each declassification rationale against a literature list
Output: agent_report.json + agent_report.md

Taxonomy: REAL_LEAK | COMPILER_INDUCED | MODEL_SPECIFIC (only on some cores) |
          ACCEPTED_BY_DESIGN (e.g. rejection-sampling outcome) |
          PUBLIC_BY_RECONSTRUCTION (value is recomputable from public outputs) | NEEDS_HUMAN

Backends: --llm replay:<file.json>  (recorded responses; reproducible)
          --llm anthropic            (needs ANTHROPIC_API_KEY; model from CT_AGENT_MODEL)
"""
import argparse, collections, hashlib, json, os, re, subprocess, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from targets import T, REGIONS, P

V = os.environ.get("CTGRIND", "/opt/ctgrind/bin/valgrind")
FLAGS = ["-O0", "-O1", "-O2", "-O3", "-Os", "-O2 NOVEC"]
SITE_RE = re.compile(r"==\d+== (Conditional jump or move depends on uninitialised value\(s\)|Use of uninitialised value of size \d+|Variable-time [^\n]*?depends on secret[^\n]*)\n==\d+==    at 0x[0-9A-F]+: ([A-Za-z0-9_.]+) \(([^)]*)\)")


def kind_of(msg):
    if msg.startswith("Conditional"): return "branch"
    if msg.startswith("Use of"): return "address"
    return "vartime:" + re.sub(r"Variable-time (.*?) depends.*", r"\1", msg)


def norm_loc(loc):
    return re.sub(r"^.*/", "", loc)          # poly.c:285 regardless of path


def build(name, cc, fl, body=None, tag=None):
    t = T[name]; f = fl.replace("NOVEC", "-fno-tree-vectorize" if cc == "gcc" else "-fno-vectorize").split()
    tag = tag or f"{name.replace('/','__')}__{cc}__{fl.replace(' ','_')}"
    src = f"agent_h/{tag}.c"; os.makedirs("agent_h", exist_ok=True); os.makedirs("agent_bin", exist_ok=True)
    open(src, "w").write(body or t["body"])
    exe = f"agent_bin/{tag}"
    r = subprocess.run([cc, *f, "-g", "-w", "-o", exe, src, *t["src"], *[f"-I{i}" for i in t["inc"]], *[f"-D{x}" for x in t["defs"]]], capture_output=True, text=True)
    return exe if r.returncode == 0 else None


def sites(exe, model="default"):
    out = subprocess.run([V, "--error-limit=no", f"--ct-vartime={model}", exe], capture_output=True, text=True, timeout=1800).stderr
    return {(kind_of(m), fn.split(".")[0], norm_loc(loc)) for m, fn, loc in SITE_RE.findall(out)}


def marked_body(name, regions):
    """Replace the harness's SECRET(...) marking with only the given components."""
    body = T[name]["body"]
    marks = " ".join(f"SECRET(sk+{o},{n});" for o, n in regions)
    body = re.sub(r"(SECRET\(sk[^;]*\);\s*)+", marks + " ", body, count=1)
    return body


# ---------------------------------------------------------------- stages 1-3
def analyse(name, model):
    jobs = [(cc, fl) for cc in ("gcc", "clang") for fl in FLAGS]
    def run(j):
        exe = build(name, *j)
        return j, (sites(exe, model) if exe else None)
    with ThreadPoolExecutor(2) as ex: per_build = dict(ex.map(run, jobs))
    clusters = collections.defaultdict(lambda: {"builds": [], "functions": set()})
    for (cc, fl), ss in per_build.items():
        for k, fn, loc in ss or ():
            c = clusters[(k, loc)]; c["builds"].append(f"{cc} {fl.replace('NOVEC','novec')}"); c["functions"].add(fn)
    # attribution: one secret component at a time, on a build where each cluster occurs
    attrib = collections.defaultdict(set)
    need = sorted({c["builds"][0] for c in clusters.values()})
    for b in need:
        cc, fl = b.split(" ", 1); fl = fl.replace("novec", "NOVEC")
        for comp, (o, n) in REGIONS.get(name, {}).items():
            exe = build(name, cc, fl, marked_body(name, [(o, n)]), tag=f"attr_{name.replace('/','__')}_{cc}_{fl.replace(' ','_')}_{comp.split()[0]}")
            for k, fn, loc in sites(exe, model) if exe else ():
                attrib[(k, loc)].add(comp)
    out = []
    for (k, loc), c in sorted(clusters.items()):
        out.append({"id": hashlib.sha1(f"{name}|{k}|{loc}".encode()).hexdigest()[:10], "target": name, "kind": k, "location": loc,
                    "functions": sorted(c["functions"]), "builds": sorted(set(c["builds"])), "n_builds": len(set(c["builds"])),
                    "compiler_dependent": len(set(c["builds"])) < len(jobs),
                    "secret_components": sorted(attrib.get((k, loc), [])) if name in REGIONS else ["(library-marked)"]})
    return out


# ---------------------------------------------------------------- stage 4
def declassifications(root):
    found = []
    for dp, _, fs in os.walk(root):
        for f in fs:
            if not f.endswith(".c") or "/test" in dp: continue
            lines = open(os.path.join(dp, f), errors="ignore").read().splitlines()
            for i, l in enumerate(lines):
                if re.search(r"CT_TESTING_DECLASSIFY\(", l) and "#define" not in l:
                    j = i - 1; com = []
                    while j >= 0 and (lines[j].strip().startswith(("/*", "*")) or lines[j].strip().endswith("*/")):
                        com.insert(0, lines[j].strip()); j -= 1
                    found.append({"file": f, "line": i + 1, "what": l.strip(), "rationale": " ".join(com)})
    return found


# ---------------------------------------------------------------- AI backends
class LLM:
    def __init__(self, spec):
        self.kind, _, arg = spec.partition(":")
        self.replay = json.load(open(arg)) if self.kind == "replay" else None

    def ask(self, key, prompt):
        if self.kind == "replay":
            r = self.replay.get(key)
            return dict(r, backend="replay (recorded; authored by Claude in-session)") if r else {"class": "NEEDS_HUMAN", "rationale": "no recorded response", "backend": "replay"}
        if self.kind == "anthropic":
            req = urllib.request.Request("https://api.anthropic.com/v1/messages", method="POST",
                  headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01", "content-type": "application/json"},
                  data=json.dumps({"model": os.environ.get("CT_AGENT_MODEL", "claude-opus-5-5"), "max_tokens": 800,
                                   "messages": [{"role": "user", "content": prompt + "\nAnswer with JSON only: {\"class\":..., \"rationale\":..., \"confidence\":0-1}"}]}).encode())
            txt = json.load(urllib.request.urlopen(req))["content"][0]["text"]
            return dict(json.loads(re.search(r"\{.*\}", txt, re.S).group(0)), backend="anthropic")
        return {"class": "NEEDS_HUMAN", "rationale": "no AI backend configured", "backend": "none"}


def triage_prompt(c):
    return (f"Constant-time report in {c['target']} ({T[c['target']]['alg']}).\n"
            f"Kind: {c['kind']} at {c['location']} in {', '.join(c['functions'])}.\n"
            f"Present in {c['n_builds']}/12 builds: {', '.join(c['builds'])}.\n"
            f"Secret components reaching it: {', '.join(c['secret_components'])}.\n"
            "Classify as REAL_LEAK, COMPILER_INDUCED, MODEL_SPECIFIC, ACCEPTED_BY_DESIGN, PUBLIC_BY_RECONSTRUCTION or NEEDS_HUMAN, citing these facts.")


def evidence_level(c, verdict):
    """What backs the verdict: machine facts or only the model's reasoning."""
    cls = verdict.get("class")
    if cls == "COMPILER_INDUCED" and c["compiler_dependent"]: return "machine-checked (build differential)"
    if cls == "PUBLIC_BY_RECONSTRUCTION" and c["secret_components"] and all(s in ("SK.prf",) for s in c["secret_components"]):
        return "machine-checked (only SK.prf -> R, which is published in the signature)"
    return "model-asserted; needs human review"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", default=",".join(T)); ap.add_argument("--model", default="default")
    ap.add_argument("--llm", default="none"); ap.add_argument("--out", default="agent_report")
    ap.add_argument("--reuse", help="reuse stage 1-4 results from an earlier report JSON")
    a = ap.parse_args()
    llm = LLM(a.llm)
    report = {"model": a.model, "llm": a.llm, "clusters": [], "declassifications": {}}
    prev = json.load(open(a.reuse)) if a.reuse else None
    for name in a.targets.split(","):
        cl = [c for c in prev["clusters"] if c["target"] == name] if prev else analyse(name, a.model)
        for c in cl:
            v = llm.ask(c["id"], triage_prompt(c)); c["triage"] = v; c["evidence_level"] = evidence_level(c, v)
        report["clusters"] += cl
        print(f"{name}: {len(cl)} clusters", file=sys.stderr)
    for lib, root in [("mlkem-native", f"{P}/mlkem-native/mlkem/src"), ("mldsa-native", f"{P}/mldsa-native/mldsa/src")]:
        ds = prev["declassifications"][lib] if prev else declassifications(root)
        for d in ds:
            key = hashlib.sha1(f"{lib}|{d['file']}|{d['what']}".encode()).hexdigest()[:10]; d["id"] = key
            d["audit"] = llm.ask(key, f"Audit this declassification in {lib}: {d['what']} -- rationale: {d['rationale']}. Is the rationale still valid given recent side-channel literature?")
        report["declassifications"][lib] = ds
    json.dump(report, open(a.out + ".json", "w"), indent=1, default=list)
    print(json.dumps({"clusters": len(report["clusters"]), "declassifications": {k: len(v) for k, v in report["declassifications"].items()}}))


if __name__ == "__main__":
    main()
