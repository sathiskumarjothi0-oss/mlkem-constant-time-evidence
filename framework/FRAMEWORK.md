# SlashGuard: processor-aware, agent-assisted constant-time assurance for PQC

KyberSlash showed three things: a correct C source can compile into a leak, whether it leaks depends on the processor, and a timing test on the wrong CPU passes anyway. SlashGuard is built around those three lessons. It answers one question per *(implementation, compiler, flags, target core)*: **does secret data reach anything that is variable-time on this core, and if so, is it a real problem and how do we fix it, with proof?**

```
 sources ──► build matrix ──► ctgrind-vt (taint + variable-time ops) ──► clusters ──┐
 (9 libs)    gcc/clang ×       branches, addresses, div/fdiv/sqrt/mul/mull         │
             6 flag sets                                                           ▼
 target core model ──► cross-compile + ISA scan ──► taint × ISA join ──► per-core candidates
 (cortex-m3, m4, …)                                                                │
                                                                                   ▼
             ┌──────────── agent layer (AI proposes, tools decide) ────────────────┐
             │ triage agent      classify each cluster; evidence level attached     │
             │ declass. auditor  check library "safe to leak" rationales vs papers  │
             │ repair agent      propose rewrite → G1 proof · G2 ctgrind · G3 ISA   │
             └──────────────────────────────────────────────────────────────────────┘
                                                                                   ▼
                                                          evidence bundle (5-point checklist)
```

## What each stage does (all implemented in this folder)

| Stage | File | Deterministic? | Output |
|---|---|---|---|
| Build matrix + ctgrind-vt | `run_matrix.py` | yes | `results/results.csv` (108 builds) |
| Cross-compile + ISA scan | `isa_scan.py` | yes | `results/isa_cortex-m3.csv`, `isa_cortex-m4.csv` |
| Taint × ISA join | `join.py` | yes | `results/join_<core>.csv` |
| Clustering, compiler differential, **secret-component attribution** | `ct_agent.py` | yes | clusters with the secret parts that reach them |
| Declassification extraction | `ct_agent.py` | yes | every `CT_TESTING_DECLASSIFY` with its comment |
| Triage + declassification audit | `ct_agent.py --llm …` | AI | class + rationale + **evidence level** |
| Verified repair | `../tools/ct-repair/ct_repair_agent.py` | AI + proofs | accepted code + full gate log |

**Secret-component attribution** re-runs each build with only one part of the secret key marked (e.g. ML-DSA `K`, `s1`, `s2`, `t0`; SLH-DSA `SK.seed`, `SK.prf`). It tells the triage agent *which secret* reaches each report. That turns "a branch depends on the key" into "this branch depends only on `SK.prf`, i.e. on R, which the signature publishes", which can be checked mechanically.

**Evidence levels.** Every AI verdict is labelled `machine-checked` (backed by a build differential or an attribution rule) or `model-asserted; needs human review`. The AI never gets the last word on its own.

## Results (x86-64 host, gcc 13.3 / clang 18.1, ctgrind-vt; pinned commits in `setup_pqc.sh`)

**Implementations:** ML-KEM-768 (pq-crystals ref, PQClean clean, mlkem-native), ML-DSA-65 (pq-crystals ref, PQClean clean, mldsa-native), SLH-DSA-SHAKE-128f (SPHINCS+ ref and PQClean, round-3; slhdsa-c, FIPS 205). The two `-native` libraries mark and declassify their own secrets; for the others the harness marks the secret parts of `sk`, and canary tests confirm the native libraries' marking is active.

1. **No KyberSlash-type operation on secrets anywhere:** 0 secret-dependent divisions, FP divisions or square roots in all **108 builds**.
2. **ML-KEM (all three) and mldsa-native: 0 reports** of any kind. ML-DSA ref/PQClean and the SLH-DSA implementations produce **30 report clusters**. Triage: 10 *public by reconstruction* (machine-checked: reached only through SK.prf → R), 4 *public by reconstruction* (model-asserted: chain lengths from lower-layer roots the verifier recomputes), 10 *accepted by design* (ML-DSA rejection sampling), **6 need human review** (ML-DSA challenge sampling, see below).
3. **Cortex-M3: 17 candidate functions in 6 libraries** where secret data meets `umull`/`smull`/`smlal` (ML-DSA NTT and Montgomery reduction; ML-KEM ciphertext compression). **Cortex-M4: 0.** This rediscovers a known Cortex-M3 problem automatically, matching the expert analysis in Greconici, Kannwischer and Sprenkels (TCHES 2021). mlkem-native and mldsa-native document the assumption (constant-time 32×32→64 multiply); the reference and PQClean code does not.
4. **Same verdicts as the KyberSlash authors' Valgrind patch** on division: identical on all **144 binaries** (both flag exactly the pre-fix `gcc -Os` and `clang -O0` builds). SlashGuard adds multiplication classes, per-core models, attribution and the agent layer.
5. **Declassification audit (24 points in mlkem-native/mldsa-native):** 22 valid as stated; 2 valid for timing but worth re-examining for combined channels. One declassifies *rejected* challenges on random-oracle grounds; Zhou et al. (2025) recover keys from rejected challenge + response using power leakage. In the reference code the same challenge drives secret-indexed memory writes (`poly_challenge`, attributed to `K` only), so a cache channel *might* supply that input. **This is a hypothesis to test, not a finding.**
6. **Verified repair:** two Cortex-M3 rewrites accepted after three attempts each. In the second task (ML-DSA `montgomery_reduce`), attempt 2 was proven equivalent but **GCC fused the shift-and-add back into `smull #0x800001` at -O2/-O3/-Os**. Only the machine-code gate caught it; a value barrier fixed it. (A complete M3 port also needs the callers' own `zeta*a` multiplies replaced.)

## Gap analysis: what recent work leaves open, and what this framework does

| Recent work | What it does | Gap left | SlashGuard |
|---|---|---|---|
| KyberSlash (TCHES 2025) | Valgrind patch for variable-time instructions; 1000+ SUPERCOP implementations | one on/off flag, division/FP only, host ISA only | operation classes incl. long multiply; per-core models; taint × target-ISA join |
| CT-KAT (ePrint 2026/1418) | multilayer screening of PQC C code, nine-class taxonomy | per-core models, secret attribution, repair not described | attribution; per-core verdicts; verified repair |
| CTGREP (ePrint 2026/2653), Breaking Bad (AsiaCCS 2025), Fun with flags (2025) | compiler-induced violations at scale; flag mitigations | variable-time *instructions* per core; repair | per-core ISA gate; repair with proofs |
| AutoBench-CT (ACSAC 2026) | quantitative comparison of 7 CT tools | benchmark, not a pipeline | a composite pipeline in that spirit, extended to cores |
| ZeroLeak (2023) | LLM patching with dynamic-analysis feedback | no equivalence proof, no target-ISA check | G1 CBMC/exhaustive proof + G3 ISA scan; compiler re-fusion caught |
| SynthCT (NDSS 2022) | per-microarchitecture safe instruction synthesis | synthesis, not auditing existing libraries | auditing existing code per core |
| ML-DSA rejection attacks (2025, 2026) | power attacks using rejected trials | declassification rationales predate them | declassification auditor flags affected rationales |

## Limits (read before citing)

- **No hardware yet.** Core models come from vendor documentation and literature. Cortex-M3 candidates are *candidates* until measured on a board (step 2).
- **Host proxy.** ctgrind-vt runs on x86-64; operation classes are a proxy for the target. The ISA join and the repair agent's G3 gate are what tie results to the real core. G3 currently uses `arm-none-eabi-gcc` only.
- **AI in this run.** No model API was available in the session. Triage verdicts, audits and repair proposals were written by Claude in-session and **recorded as replay files** (`replay_triage.json`, `../tools/ct-repair/attempts_replay.json`). The deterministic stages and all gates ran for real. With `ANTHROPIC_API_KEY` set, `--llm anthropic` runs the same loop live.
- **Proof decomposition.** For `montgomery_reduce` the AI proposed the lemma split; CBMC proved each lemma, including a composition lemma, but a reviewer should confirm the lemmas describe the candidate's actual code.
- **Scope.** Timing only. Power, EM and fault attacks are out of scope, except that the declassification audit flags rationales that only hold for timing.

## Reproduce

```bash
./scripts/setup.sh && ./framework/setup_pqc.sh          # Kyber trees + six PQC libraries at pinned commits
tools/ctgrind-vt/build.sh                               # ctgrind-vt into /opt/ctgrind
cd framework
python3 run_matrix.py results.csv                       # 108 builds × 3 checker modes  (~4 min on 2 cores)
python3 isa_scan.py cortex-m3 && python3 join.py cortex-m3
python3 ct_agent.py --llm replay:replay_triage.json --out agent_report
python3 ../tools/ct-repair/ct_repair_agent.py --llm replay:../tools/ct-repair/attempts_replay.json \
        --tasks ../tools/ct-repair/tasks.json            # needs cbmc + cvc5
```

## Roadmap

1. **Hardware (step 2):** STM32 "Blue Pill" (Cortex-M3) and STM32F4 (M4): microbenchmark every candidate with the operand values the code actually produces, and turn the per-core model from documentation into measurement.
2. **Live agent runs:** `--llm anthropic` over all 17 M3 candidates; report acceptance rate, attempts per fix, and how often each gate is the one that rejects.
3. **Test the challenge-sampling hypothesis:** measure cache leakage of rejected challenges in `poly_challenge` (ref/PQClean) on a real CPU.
4. **More targets:** RISC-V (rv32imc), Cortex-A7 (KyberSlash's platform), Falcon and HQC.
5. **Outreach:** share the M3 findings and the declassification-audit results with the pq-code-package maintainers.

## References
Bernstein et al., KyberSlash, TCHES 2025 · Greconici, Kannwischer, Sprenkels, Compact Dilithium Implementations on Cortex-M3 and Cortex-M4, TCHES 2021 · Lee et al., CT-KAT, ePrint 2026/1418 · Liu, Martínez Gavier, CTGREP, ePrint 2026/2653 · Lai et al., A Quantitative Evaluation of Constant-Time Analysis Tools, ACSAC 2026 · Schneider et al., Breaking Bad, AsiaCCS 2025 · Geimer, Maurice, Fun with flags, 2025 · Tol, Sunar, ZeroLeak, 2023 · Zhou et al., Rejected Challenges Pose New Challenges, 2025 · Zhao, Rejection Matters, ePrint 2026/056 · SynthCT, NDSS 2022.
