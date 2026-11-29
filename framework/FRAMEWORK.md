# SlashGuard: processor-aware, agent-assisted constant-time assurance for PQC

KyberSlash showed three things: a correct C source can compile into a leak, whether it leaks depends on the processor, and a timing test on the wrong CPU passes anyway. SlashGuard is built around those three lessons. It answers one question per *(implementation, compiler, flags, target core)*: **does secret data reach anything that is variable-time on this core, and if so, is it a real problem and how do we fix it, with proof?**

```
 sources ──► build matrix ──► ctgrind-vt (taint + variable-time ops) ──► clusters ──┐
 (11 impls,  gcc/clang ×       branches, addresses, div/fdiv/sqrt/mul/mull         │
  5 algs)    6 flag sets                                                           ▼
 target core model ──► cross-compile + ISA scan ──► taint × ISA join ──► per-core candidates
 (M3, M4, A7, RV32 ±Zkt)                                                           │
                                                                                   ▼
 dual execution (two secrets, same public inputs) ──► CONFIRMED / REFUTED per cluster
                                                                                   │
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
| Build matrix + ctgrind-vt | `run_matrix.py` | yes | `results/results.csv` (132 builds) |
| Cross-compile + ISA scan | `isa_scan.py` | yes | `results/isa_<core>.csv` for 5 core models |
| Taint × ISA join | `join.py` | yes | `results/join_<core>.csv` |
| Clustering, compiler differential, **secret-component attribution** | `ct_agent.py` | yes | clusters with the secret parts that reach them |
| Declassification extraction | `ct_agent.py` | yes | every `CT_TESTING_DECLASSIFY` with its comment |
| **Relational confirmation** (dual execution) | `ct_confirm.py` | yes | `relational_results.json` |
| Rejected-challenge leakage model | `challenge_leak.py` (+ `challenge_check/`) | yes (seeded) | `results/challenge_leak.json` |
| CI regression checks | `ci_check.py`, `../.github/workflows/ci.yml` | yes | pass/fail |
| Triage + declassification audit | `ct_agent.py --llm …` | AI | class + rationale + **evidence level** |
| Verified repair | `../tools/ct-repair/ct_repair_agent.py` | AI + proofs | accepted code + full gate log |

**Secret-component attribution** re-runs each build with only one part of the secret key marked (e.g. ML-DSA `K`, `s1`, `s2`, `t0`; SLH-DSA `SK.seed`, `SK.prf`). It tells the triage agent *which secret* reaches each report. That turns "a branch depends on the key" into "this branch depends only on `SK.prf`, i.e. on R, which the signature publishes", which can be checked mechanically.

**Relational confirmation.** Taint over-approximates: a compiler can rewrite code so that the secret terms cancel (pointer = base + 8·s, index = i − s) and memcheck still reports. `ct_confirm.py` builds the same configuration once, runs it under Valgrind lackey with two different secret keys and identical public inputs (deterministic DRBG), and compares what an attacker could see: the executed instruction sequence and every data address. It works on the whole trace, or per reported site (address set, successor set, execution count, and the *ordered* sequence of branch outcomes and addresses). Identical traces refute a report for those key pairs; a difference confirms it and gives the first diverging instruction.

**Per-core models.** `udiv/sdiv` are variable-time on Cortex-M3, M4 and A7; on M3 also `umull/smull/umlal/smlal`. On RISC-V with Zkt, `div/divu/rem/remu` are excluded (`mul*` is on the Zkt data-independent list); without Zkt, `mul*` too.

**Evidence levels.** Every AI verdict is labelled `machine-checked` (backed by dual execution, a build differential or an attribution rule) or `model-asserted; needs human review`. The AI never gets the last word on its own.

## Results (x86-64 host, gcc 13.3 / clang 18.1, ctgrind-vt; pinned commits in `setup_pqc.sh`)

**Implementations (11, five algorithms):** ML-KEM-768 (pq-crystals ref, PQClean clean, mlkem-native), ML-DSA-65 (pq-crystals ref, PQClean clean, mldsa-native), SLH-DSA-SHAKE-128f (SPHINCS+ ref and PQClean, round 3; slhdsa-c, FIPS 205), HQC-128 (PQClean clean, 2023-04-30 version) and Falcon-512 (PQClean clean). The two `-native` libraries mark and declassify their own secrets; for the others the harness marks the secret parts of `sk`. PQClean is archived; its HQC and Falcon copies are not the current upstream code.

1. **No KyberSlash-type operation on secrets anywhere:** 0 secret-dependent divisions, FP divisions or square roots in all **132 builds** (11 implementations × 2 compilers × 6 flag sets).
2. **63 report clusters** (ML-KEM and mldsa-native: 0). **37 are machine-checked**: 21 by dual execution, 10 by attribution (SK.prf → R), 6 by build differential. 26 rest on the model's reasoning.

   | | Clusters | Verdicts |
   |---|---|---|
   | ML-DSA ref, PQClean | 16 | 10 accepted by design (rejection sampling); 6 challenge sampling, quantified below |
   | SLH-DSA (3 impls) | 14 | 14 public by reconstruction (10 machine-checked) |
   | HQC (PQClean) | 16 | 7 compiler-induced (clang only), 7 taint artefacts (refuted), 2 need review |
   | Falcon (PQClean) | 17 | 1 compiler-induced (gcc, confirmed), 7 accepted by design, 5 public data, 4 taint artefacts (refuted) |

3. **HQC, clang: confirmed secret-dependent branch.** Dual execution of decapsulation under two keys diverges at event 69,620,116 in `vect_set_random_fixed_weight`: clang emits `cmp/je` on `index_tab[j] == i`. **This is a rediscovery of CVE-2025-52473** (HQC reference code compiled with Clang above -O0; Lai et al.; fixed in liboqs 0.14.0), not a new finding. It shows that the pipeline finds a real, published leak without being told where to look. The same clang builds also branch in the Reed-Solomon decoder (`compute_elp`, `compute_error_values`) and `gf_carryless_mul`; gcc builds are clean.
4. **HQC, gcc: refuted.** gcc reports in `base_mul` and `single_bit_mask` look like leaks to taint analysis, but 218,585,913 traced events are identical under two keys: gcc's induction-variable rewrite makes the secret terms cancel. These are taint artefacts.
5. **Falcon, gcc: confirmed compiler-introduced branch in `fpr_floor`.** The source clamp is branchless, but every gcc build (-O0 to -Os) emits a conditional jump; at -O2 it is `sub $0x3fe; js` on the exponent of the sampler centre μ, i.e. a branch on whether |μ| < 0.5, executed 1024 times per signature. Under two keys the counts match (1024) but the ordered branch outcomes differ. Clang keeps it branch-free. **Not a new class:** wolfSSL hardened the same `fpr_floor` select against optimizer-introduced branches (PR #11639, Oct 2026). Exploitability here was not measured.
6. **Falcon, clang: refuted.** Reports in `fpr_ursh`, `fpr_rint` and `do_sign_dyn` (shift counts and vector lanes after vectorisation) show identical per-site address sets, successors and ordered sequences. The remaining Falcon reports are rejection-loop exits (counts differ, as the design allows) and the encoding of the published signature.
7. **Per-core candidates (secret operand seen on host × forbidden instruction in the target build):**

   | Core model | Candidate functions | Notes |
   |---|---|---|
   | Cortex-M3 | **21** in 8 implementations | ML-DSA NTT and Montgomery reduction, ML-KEM compression, Falcon `fpr_mul`/`fpr_expm_p63`, HQC `reduce`/`vect_set_random_fixed_weight` (`umull`) |
   | Cortex-M4 | 0 | |
   | Cortex-A7 | 0 | |
   | RV32IMC + Zkt | 0 | |
   | RV32IMC, no Zkt | **14** | `mul`/`mulhu` on secrets, incl. Falcon `fpr_mul`, `mq_montymul` |

   The M3 multiply problem matches Greconici, Kannwischer and Sprenkels (TCHES 2021). mlkem-native and mldsa-native document the assumption (constant-time 32×32→64 multiply); the reference and PQClean code does not.
8. **Same verdicts as the KyberSlash authors' Valgrind patch** on division: identical on all **144 binaries**.
9. **Rejected-challenge leakage, quantified.** `poly_challenge` (SampleInBall) loads and stores `c[b]` at a secret index. For an accepted signature `c` is public; for a rejected attempt it is not, and Zhou et al. (2025) use rejected challenges in power attacks. `challenge_leak.py` computes what an ideal, noise-free observer of each access's address block learns. The access model is checked against lackey traces of the real binary (4 seeds, `challenge_check/`). Signs are values, never addresses, so they never leak this way.

   | Observer granularity | ML-DSA-44: support bits leaked (of 153.8) | Challenge bits left (of 192.8) |
   |---|---|---|
   | 4 B (exact address) | 153.8 | 39.0 (signs only) |
   | 32 B | 45.8 – 66.4 | 126.4 – 146.9 |
   | **64 B (cache line)** | **24.1 – 51.5** | **141.2 – 168.7** |
   | 128 B | 9.3 – 46.3 | 146.5 – 183.5 |
   | 4096 B (page) | 0 | 192.8 |

   The ranges are rigorous lower and upper bounds (exact entropy of the part below N−τ; sub-additivity for the rest). ML-DSA-65 and -87 behave similarly (`results/challenge_leak.json`). **Conclusion:** a cache-line channel alone narrows a rejected challenge but leaves well over 128 bits, so it does not supply it. An exact-address channel (e.g. a controlled-channel attack on an enclave) gives the whole support. The earlier hypothesis is downgraded to *partial leakage, relevant only combined with another channel*.
10. **Declassification audit (24 points in mlkem-native/mldsa-native):** 22 valid as stated; 2 valid for timing but worth re-examining for combined channels (see 9).
11. **Verified repair:** two Cortex-M3 rewrites accepted after three attempts each; in `montgomery_reduce` only the machine-code gate caught GCC fusing the shift-and-add back into `smull` (fixed with a value barrier).

## Gap analysis: what recent work leaves open, and what this framework does

| Recent work | What it does | Gap left | SlashGuard |
|---|---|---|---|
| KyberSlash (TCHES 2025) | Valgrind patch for variable-time instructions; 1000+ SUPERCOP implementations | one on/off flag, division/FP only, host ISA only | operation classes incl. long multiply; per-core models; taint × target-ISA join |
| CT-KAT (ePrint 2026/1418) | multilayer screening of PQC C code, nine-class taxonomy | per-core models, secret attribution, repair not described | attribution; per-core verdicts; verified repair |
| CTGREP (ePrint 2026/2653), Breaking Bad (AsiaCCS 2025), Fun with flags (2025) | compiler-induced violations at scale; flag mitigations | variable-time *instructions* per core; repair | per-core ISA gate; repair with proofs |
| AutoBench-CT (ACSAC 2026) | quantitative comparison of 7 CT tools | benchmark, not a pipeline | a composite pipeline in that spirit, extended to cores |
| ZeroLeak (2023) | LLM patching with dynamic-analysis feedback | no equivalence proof, no target-ISA check | G1 CBMC/exhaustive proof + G3 ISA scan; compiler re-fusion caught |
| SynthCT (NDSS 2022) | per-microarchitecture safe instruction synthesis | synthesis, not auditing existing libraries | auditing existing code per core |
| ML-DSA rejection attacks (2025, 2026) | power attacks using rejected trials | declassification rationales predate them; cache side of the challenge not quantified | auditor flags affected rationales; bounds on what an address observer learns |
| Taint tools in general (memcheck, ctgrind, TIMECOP) | report secret flow into branches and addresses | over-approximate: compiler rewrites make secret terms cancel | dual-execution confirmation separates confirmed leaks from artefacts |
| CVE-2025-52473 (HQC, 2025) | clang-induced branches in HQC reference code | found by hand | rediscovered automatically and confirmed by dual execution |

## Limits (read before citing)

- **No hardware yet.** Core models come from vendor documentation and literature. Cortex-M3 candidates are *candidates* until measured on a board (step 2).
- **Host proxy.** ctgrind-vt and dual execution run on x86-64; the compiler-induced branches above are x86-64 code generation and may differ on other targets. The ISA join and the repair agent's G3 gate tie results to the real core. G3 uses `arm-none-eabi-gcc` only.
- **AI in this run.** No model API was available in the session. Triage verdicts, audits and repair proposals were written by Claude in-session and **recorded as replay files** (`replay_triage.json`, `../tools/ct-repair/attempts_replay.json`). The deterministic stages and all gates ran for real. With `ANTHROPIC_API_KEY` set, `--llm anthropic` runs the same loop live.
- **Proof decomposition.** For `montgomery_reduce` the AI proposed the lemma split; CBMC proved each lemma, including a composition lemma, but a reviewer should confirm the lemmas describe the candidate's actual code.
- **Dual execution covers the tested key pairs only.** REFUTED means no difference for those keys and that public input, not a proof for all keys. Per-site checks compare counts, sets and ordered sequences, not timing.
- **Not new vulnerabilities.** The two confirmed compiler-induced branches (HQC clang, Falcon gcc `fpr_floor`) belong to already published classes, in archived PQClean code. They validate the pipeline; they are not new disclosures.
- **Scope.** Timing only. Power, EM and fault attacks are out of scope, except that the declassification audit flags rationales that only hold for timing.

## Reproduce

```bash
./scripts/setup.sh && ./framework/setup_pqc.sh          # Kyber trees + six PQC repos at pinned commits
tools/ctgrind-vt/build.sh                               # ctgrind-vt into /opt/ctgrind
cd framework
python3 run_matrix.py results.csv                       # 132 builds × 3 checker modes
for c in cortex-m3 cortex-m4 cortex-a7 rv32imc-zkt rv32imc-nozkt; do python3 isa_scan.py $c && python3 join.py $c; done
python3 ct_confirm.py hqc/pqclean-clean clang -O3 PQCLEAN_HQC128_CLEAN_crypto_kem_dec   # whole-trace dual execution
python3 ct_confirm.py --sites falcon/pqclean-clean gcc -O2 sampler                      # per-site
python3 ct_agent.py --llm replay:replay_triage.json --reuse agent_pass4.json \
        --relational relational_results.json --out agent_report
python3 challenge_leak.py 1 && (cd challenge_check && sh run.sh)
python3 ci_check.py replay && python3 ci_check.py controls   # what CI runs
```

## Roadmap

1. **Hardware (step 2):** STM32 "Blue Pill" (Cortex-M3) and STM32F4 (M4): microbenchmark every candidate with the operand values the code actually produces.
2. **Live agent runs:** `--llm anthropic` over all candidates; report acceptance rate, attempts per fix and which gate rejects.
3. **Dual execution on more key pairs** and on target-ISA emulation (QEMU plugins) so the relational check matches the target, not only x86-64.
4. **Falcon `fpr_floor`:** measure the leak on a real CPU and test the branchless fix under gcc.
5. **Outreach:** share the per-core findings and the declassification audit with the pq-code-package maintainers.

## References
Bernstein et al., KyberSlash, TCHES 2025 · Greconici, Kannwischer, Sprenkels, Compact Dilithium Implementations on Cortex-M3 and Cortex-M4, TCHES 2021 · Lee et al., CT-KAT, ePrint 2026/1418 · Liu, Martínez Gavier, CTGREP, ePrint 2026/2653 · Lai et al., A Quantitative Evaluation of Constant-Time Analysis Tools, ACSAC 2026 · Schneider et al., Breaking Bad, AsiaCCS 2025 · Geimer, Maurice, Fun with flags, 2025 · Tol, Sunar, ZeroLeak, 2023 · Zhou et al., Rejected Challenges Pose New Challenges, 2025 · Zhao, Rejection Matters, ePrint 2026/056 · SynthCT, NDSS 2022 · CVE-2025-52473 (HQC, Lai et al.) · wolfSSL PR #11639, Falcon ct hardening (2026) · Howe et al., Isochronous Gaussian Sampling, PQCrypto 2020.
