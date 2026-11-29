#!/usr/bin/env python3
"""Regression checks run by CI (.github/workflows/ci.yml).

  replay    no native tools needed: re-run the agent triage from the recorded taint pass,
            the recorded AI responses and the dual-execution results, and re-run the
            rejected-challenge leakage model; both must reproduce the committed results.
  controls  needs ctgrind-vt, stock Valgrind, gcc and clang: known-answer tests for the tools.
            unit test classes, KyberSlash (positive), fixed Kyber (negative), Clangover by
            dual execution (positive) and its fix (negative).
"""
import json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
CT = os.environ.get("CTGRIND", "/opt/ctgrind/bin/valgrind")
fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}"); ok or fails.append(name)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def replay():
    out = os.path.join(tempfile.mkdtemp(), "report")
    r = run([sys.executable, "ct_agent.py", "--llm", "replay:replay_triage.json", "--reuse", "agent_pass4.json",
             "--relational", "relational_results.json", "--out", out], cwd=HERE)
    check("agent replay runs", r.returncode == 0, "" if r.returncode == 0 else r.stderr[-300:])
    if r.returncode == 0:
        key = lambda c: (c["id"], c["triage"]["class"], c["evidence_level"])
        new = [key(c) for c in json.load(open(out + ".json"))["clusters"]]
        old = [key(c) for c in json.load(open(os.path.join(HERE, "results/agent_report.json")))["clusters"]]
        check("agent replay reproduces results/agent_report.json", new == old, f"{len(new)} clusters")
        cl = json.load(open(out + ".json"))["clusters"]
        check("every cluster has a recorded triage", all(c["triage"].get("backend") != "none" for c in cl))
    d = tempfile.mkdtemp()
    r = run([sys.executable, os.path.join(HERE, "challenge_leak.py"), "1"], cwd=d)
    same = r.returncode == 0 and json.load(open(os.path.join(d, "challenge_leak.json"))) == \
        json.load(open(os.path.join(HERE, "results/challenge_leak.json")))
    check("rejected-challenge leakage model reproduces results/challenge_leak.json", same)


def errors(out, pat):
    return len(re.findall(rf"^==\d+== {pat}", out, re.M))


def controls():
    d = tempfile.mkdtemp(); ut = os.path.join(d, "ut")
    run(["gcc", "-O0", "-g", "-o", ut, os.path.join(ROOT, "tools/ctgrind-vt/unit_test.c"), "-lm"], check=True)
    o = run([CT, "--ct-vartime=default", ut]).stderr
    check("unit test default: div, fdiv, sqrt reported once each, mul not",
          (errors(o, "Variable-time integer division"), errors(o, "Variable-time floating-point division"),
           errors(o, "Variable-time floating-point square root"), errors(o, "Variable-time integer multiplication")) == (1, 1, 1, 0))
    o = run([CT, "--ct-vartime=all", ut]).stderr
    check("unit test all: mul reported", errors(o, "Variable-time integer multiplication") == 1)
    check("unit test: taint survives a report (Cond after DIV)", errors(o, "Conditional jump") >= 1)

    run([os.path.join(ROOT, "scripts/setup.sh")], check=True)
    def ct_build(tree, cc, flags):
        exe = os.path.join(d, f"{tree}_{cc}")
        run([os.path.join(ROOT, "scripts/build_ct.sh"), os.path.join(ROOT, "third_party", tree), cc, flags, exe], check=True)
        return exe
    exe = ct_build("kyber-vuln", "gcc", "-Os")
    o = run([CT, "--ct-vartime=default", exe]).stderr
    n = errors(o, "Variable-time integer division")
    check("KyberSlash (kyber-vuln, gcc -Os): ctgrind-vt reports secret division", n > 0 and "poly_tomsg" in o, f"{n} reports")
    o = run(["valgrind", exe]).stderr
    check("KyberSlash: stock memcheck reports nothing (the blind spot)", "ERROR SUMMARY: 0 errors" in o)
    o = run([CT, "--ct-vartime=default", ct_build("kyber-fixed", "gcc", "-Os")]).stderr
    check("fixed Kyber (gcc -Os): 0 reports", "ERROR SUMMARY: 0 errors" in o)

    def confirm(sub):
        env = dict(os.environ, **({"TREE_SUB": sub} if sub else {}))
        r = run([sys.executable, "ct_confirm.py", "mlkem/pqcrystals-ref", "clang", "-Os", "poly_frommsg,crypto_kem_dec"], cwd=HERE, env=env)
        return json.loads(r.stdout) if r.returncode == 0 else {"verdict": "ERROR: " + r.stderr[-200:]}
    v = confirm("kyber-fixed:kyber-preclangover")
    check("Clangover (clang -Os): dual execution CONFIRMED in poly_frommsg",
          v["verdict"] == "CONFIRMED" and "poly_frommsg" in v.get("first_divergence", {}).get("function", ""), v["verdict"])
    v = confirm(None)
    check("Clangover fix (clang -Os): dual execution REFUTED", v["verdict"] == "REFUTED", v["verdict"])

    run([os.path.join(HERE, "setup_pqc.sh"), "dilithium"], check=True)
    r = run(["sh", "run.sh"], cwd=os.path.join(HERE, "challenge_check"),
            env=dict(os.environ, PQC_ROOT=os.environ.get("PQC_ROOT", os.path.join(ROOT, "third_party/pqc"))))
    check("SampleInBall access model matches lackey traces of the real binary (4 seeds)",
          r.stdout.count(": True") == 8 and ": False" not in r.stdout, r.stderr[-200:])


if __name__ == "__main__":
    {"replay": replay, "controls": controls}[sys.argv[1]]()
    print(f"\n{len(fails)} failed" if fails else "\nall checks passed"); sys.exit(1 if fails else 0)
