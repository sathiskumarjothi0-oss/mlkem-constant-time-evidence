# ML-KEM constant-time evidence: KyberSlash & Clangover, measured

[![Watch the video](https://img.youtube.com/vi/UEA1OkY4TKk/maxresdefault.jpg)](https://youtu.be/UEA1OkY4TKk)

▶️ **Video:** [Is ML-KEM Really Constant-Time? KyberSlash & Clangover Tested With Real Experiments](https://youtu.be/UEA1OkY4TKk)

This repository has reproducible experiments on two real timing vulnerabilities in the Kyber / ML-KEM reference implementation ([pq-crystals/kyber](https://github.com/pq-crystals/kyber)):

- **KyberSlash**: a secret-dependent division by `q = 3329` in `poly_tomsg` / `poly_compress`
- **Clangover** (CVE-2024-37880): branch-free C in `poly_frommsg` that Clang 15–18 compiles into a secret-dependent branch

It also tries to answer a practical question: **what is the minimum reproducible evidence needed to support a constant-time claim?**

---

## Key results

All results below were measured on a 2-vCPU cloud VM (Intel Xeon, family 6 model 173) running gcc 13.3.0, clang 18.1.3 and Valgrind 3.22.0. See [`results/environment.txt`](results/environment.txt).

| Build | Static finding | Valgrind taint check | Timing test (3 × 200,000 decaps) |
|---|---|---|---|
| KyberSlash: pre-fix `4ecce06`, `gcc -Os` | **IDIV present** | 0 errors (blind spot) | t = 0.49, −0.44, 0.50 → no leak *on this CPU* |
| Clangover: pre-fix `11d00ff`, `clang -Os` | **secret branch** | **256 errors** in `poly_frommsg` | **t = −32.9, −234.7, −148.9** → leak |
| Fixed: `3edd5af` | no IDIV (20/20 builds) | 0 errors (10/10 builds) | \|t\| ≤ 3.1 (6 runs) |

### 1. Does the compiler emit DIV? ([`results/div_matrix.txt`](results/div_matrix.txt))
In the pre-fix code, `gcc -Os` and `clang -O0` emit a hardware `idiv` in both `poly_tomsg` and `poly_compress`. At every other optimisation level the compiler happens to replace the division with a multiplication. The fixed code has **0 divisions in all 20 builds**.

```
pre-fix gcc -Os (poly_tomsg)              fixed gcc -Os (poly_tomsg)
  mov   $0xd01,%r9d      ; 3329             lea   0x681(%rax,%rax,1),%eax
  lea   0x680(%rax,%rax,1),%eax             imul  $0x13afb,%eax,%eax   ; × 80635
  cltd                                      shr   $0x1c,%eax           ; >> 28
  idiv  %r9d             ; secret ÷ q       and   $0x1,%eax
```
The multiply-and-shift replacement was checked exhaustively: for all 3,329 inputs the function receives (−1664 … 1664), it gives the same bit as the division.

> **Update:** this scan only looked at `poly.c`. The ctgrind-vt checker (section 7) found a third secret division in the same builds, `polyvec_compress` in `polyvec.c`, which is also a KyberSlash2 location. The disassembly confirms one `idiv` there for `gcc -Os` and `clang -O0`.

### 2. Does DIV leak on this CPU? ([`results/div_latency.csv`](results/div_latency.csv))
![IDIV latency](figures/div_latency.png)
No. IDIV latency is flat on this Xeon, at 9.1–9.3 TSC ticks per chain iteration for all 417 tested dividends. 64-bit division is also flat across operand sizes.

### 3. Timing test of the KyberSlash binary
![KyberSlash histogram](figures/hist_kyberslash.png)
No leakage was detected on this CPU. The [KyberSlash paper](https://eprint.iacr.org/2024/1049) recovered keys from the same code on a Raspberry Pi 2 (Cortex-A7) and on an Arm Cortex-M4. **A passing timing test is evidence about one CPU, not proof.** The IDIV in the disassembly is the evidence that holds on any CPU.

### 4. Valgrind taint check ([`results/valgrind_matrix.txt`](results/valgrind_matrix.txt))
The pre-fix code built with Clang 18 at `-O1`, `-Os` and `-O2 -fno-vectorize` produces **exactly 256 reports**, one per message bit:
```
Conditional jump or move depends on uninitialised value(s)
   at pqcrystals_kyber768_ref_poly_frommsg (poly.c:179)
   by pqcrystals_kyber768_ref_indcpa_enc (indcpa.c:269)
   by pqcrystals_kyber768_ref_dec (kem.c:158)
```
Every GCC build and every build of the fixed code reports 0 errors.

### 5. Timing test: Clangover vs fixed code
![Clangover histogram](figures/hist_clangover.png)
![t-values](figures/tvalues.png)

### 6. Tools have blind spots
Standard Valgrind memcheck reports **0 errors on the KyberSlash binary** even though it contains `idiv`, because memcheck tracks branches and addresses but not division operands. The KyberSlash authors patched Valgrind to catch exactly this. Every tool checks one leakage model, so a claim needs to say which one.

### 7. New tool: ctgrind-vt, Valgrind that also checks variable-time instructions ([`tools/ctgrind-vt`](tools/ctgrind-vt), [`results/ctgrind_vt_matrix.txt`](results/ctgrind_vt_matrix.txt))
A patch to Valgrind 3.22.0 memcheck (228 added lines) adds `--ct-vartime=<classes>`. When secret (undefined) data reaches an operation in a chosen class, it reports a new error kind:

```
Variable-time integer division (DIV/IDIV/UDIV/SDIV) depends on secret (uninitialised) value(s)
   at pqcrystals_kyber768_ref_poly_tomsg (poly.c:190)
```

| Class | Operations | Typical reason |
|---|---|---|
| `div` | integer division and remainder | variable latency on many cores (KyberSlash) |
| `fdiv`, `sqrt` | floating-point division, square root | operand-dependent latency |
| `mull` | widening / 64-bit multiplies | early-terminating `UMULL`/`SMULL` (e.g. Cortex-M3) |
| `mul` | all integer multiplies | cores with early-terminating `MUL` (e.g. ARM7TDMI) |
| `default` | `div,fdiv,sqrt` | |

Unlike memcheck's usual check, it does **not** mark a value safe after reporting it, so secret data is still tracked further down the code.

**Results across 36 builds (3 code versions × 2 compilers × 6 flag sets):**
- **KyberSlash:** caught in exactly the two builds that emit `idiv` (`gcc -Os`, `clang -O0`), in `poly_tomsg`, `poly_compress` *and* `polyvec_compress`. Stock memcheck reports 0 in both.
- **Clangover:** still caught, 256 reports in `poly_frommsg`, as before.
- **Fixed code:** 0 reports in all 12 builds under `default`.
- **Unit test** ([`unit_test.c`](tools/ctgrind-vt/unit_test.c)): secret division, floating-point division, square root and multiply are each reported only when their class is enabled. Division of public data is never reported.

**A candidate for Cortex-M3 review:** under `mull`, the *fixed* `polyvec_compress` still multiplies a secret by a 64-bit constant (`d0 *= 645084`), which `arm-none-eabi-gcc -mcpu=cortex-m3` compiles to `umull` at every optimisation level. On Cortex-M3, `UMULL` takes 3 to 5 cycles, and the short counts apply only when both operands are below 65536 ([BearSSL notes](https://bearssl.org/ctmul.html)). Here the constant is always above 65536, so by the manual's rule the timing should be constant. That makes this **a candidate to measure, not a confirmed leak**: exactly what step 2 (on-device microbenchmarks) is for.

### 8. AI-assisted verified repair ([`tools/ct-repair`](tools/ct-repair))
AI can propose constant-time rewrites quickly, but they can't be trusted on the AI's word. `verify_repair.py` accepts a candidate only if it passes three independent gates:

1. **Equivalence:** the same output as the reference for every input in the domain, checked exhaustively.
2. **ctgrind-vt:** 0 reports with its input marked secret, under the target's leakage model.
3. **Target machine code:** cross-compiled for the target core at `-O0/-O2/-Os/-O3`, with none of that model's forbidden instructions present.

**Demonstration:** Claude proposed an M3-safe `compress11` (the step above, without `umull`) in this session. It took three attempts, and the gates rejected the first two:

| Attempt | Result | What the gates caught |
|---|---|---|
| 1 | rejected before the full run | the quotient estimate was sometimes 1 too high (pre-check) |
| 2 | REJECT | all 1,664 negative inputs wrong: a missing 16-bit wraparound |
| 3 | **ACCEPT** | 3,329/3,329 inputs equal · 0 ctgrind-vt reports · no `umull`/`udiv` at any `-O` level |

The reference fails gates 2 and 3 under the same model (64 reports; `umull` at every level). The candidate is equivalent only on the reduced domain [−1664, 1664]; the caller guarantees that range (`polyvec_reduce` runs before `pack_ciphertext`). The full report is in [`examples/compress11_report_cortex-m3.json`](tools/ct-repair/examples/compress11_report_cortex-m3.json).

```bash
tools/ctgrind-vt/build.sh                                   # build ctgrind-vt into /opt/ctgrind
CTGRIND=/opt/ctgrind/bin/valgrind scripts/ctgrind_matrix.sh  # reproduce section 7
python3 tools/ct-repair/verify_repair.py \
  --ref  tools/ct-repair/examples/compress11_ref.c:ref_compress11 \
  --cand tools/ct-repair/examples/compress11_candidate.c:cand_compress11 \
  --domain=-1664:1664 --model cortex-m3                      # reproduce section 8
```

**Limits:** ctgrind-vt runs on the host ISA (here x86-64), so the operation classes act as a proxy for what the target core does. That is why `verify_repair.py` also scans the real target machine code. The leakage models are hand-written from vendor documentation and literature and still need on-device measurement (step 2). None of this proves the candidate is faster or slower on M3; it has not been run on hardware.

### 9. SlashGuard framework: five PQC algorithms, per-core verdicts, dual-execution confirmation, agentic triage and repair ([`framework/FRAMEWORK.md`](framework/FRAMEWORK.md))
The tools above are now one pipeline, run over **ML-KEM, ML-DSA, SLH-DSA, HQC and Falcon in 11 implementations (132 builds)**:
- **0 secret-dependent divisions/FP operations in all 132 builds**; all three ML-KEM implementations and mldsa-native report nothing at all.
- **Dual execution separates real leaks from taint artefacts.** Each build runs twice with different secret keys and the same public input, and the traces are compared. It **independently rediscovered CVE-2025-52473** in PQClean's HQC (clang emits a secret-dependent `je` in `vect_set_random_fixed_weight`; traces diverge at event 69,620,116). It **refuted** gcc's HQC reports (218,585,913 identical events). In Falcon it **confirmed** a gcc-introduced branch in `fpr_floor` inside the Gaussian sampler, the same class wolfSSL hardened in 2026. Both confirmed issues are known classes in archived PQClean code, not new disclosures.
- **Per-core candidates:** Cortex-M3 **21** functions (long multiply on secrets, incl. Falcon `fpr_mul`); RISC-V without Zkt **14** (`mul`/`mulhu`); Cortex-M4, Cortex-A7 and RISC-V with Zkt **0**. The M3 result matches Greconici, Kannwischer and Sprenkels (TCHES 2021).
- **Rejected ML-DSA challenges, quantified:** an ideal cache-line observer of `poly_challenge` learns 24–52 of 153.8 support bits for ML-DSA-44 and no sign bits, so 141–169 bits of a rejected challenge remain. A cache channel alone does not give the challenge; an exact-address channel does.
- **Agent layer:** 63 clusters triaged, **37 machine-checked** (21 by dual execution); 24 library declassifications audited; two Cortex-M3 repairs **proven equivalent with CBMC**, one of which GCC re-fused into `smull` until the machine-code gate caught it.
- **CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) replays the triage and leakage model, and runs known-answer controls: ctgrind-vt unit test, KyberSlash (caught; stock memcheck blind), fixed Kyber (clean), Clangover by dual execution (confirmed) and its fix (refuted).
- AI verdicts and proposals in this run were written by Claude in-session and recorded as replay files; the deterministic stages and every gate ran for real. No hardware measurements yet. See *Limits* in FRAMEWORK.md.

---

## Minimum reproducible evidence for a constant-time claim

1. **Pin the artifact:** source commit, compiler and version, exact flags, target ISA, and a hash of the tested binary
2. **Static check of that exact binary:** no secret-dependent branches, no secret-dependent memory addresses, and no variable-latency instructions (such as DIV) on secrets
3. **Dynamic check:** a dudect-style fixed-vs-random test on a named CPU, with the core pinned, sample counts stated and every t-value reported
4. **State the leakage model** and what is out of scope (for example frequency effects like Hertzbleed, power, EM)
5. **Publish the harness and raw data** so anyone can rerun them

---

## Reproduce it

Requirements: x86-64 Linux, `gcc`, `clang`, `binutils` (objdump), `valgrind` with headers, `taskset`, and Python 3 with numpy and matplotlib for the figures.

```bash
git clone https://github.com/sathiskumarjothi0-oss/mlkem-constant-time-evidence.git
cd mlkem-constant-time-evidence
./scripts/run_all.sh                 # full run; writes to results-local/
N=20000 ./scripts/run_all.sh         # quicker smoke test
CPU=2 ./scripts/run_all.sh           # pin timing tests to a different core
python3 scripts/plot_figures.py      # regenerate figures from results/
```

`scripts/setup.sh` fetches pq-crystals/kyber at three commits:

| Worktree | Commit | State |
|---|---|---|
| `third_party/kyber-vuln` | `4ecce06` | before the KyberSlash fixes (has `/KYBER_Q`) |
| `third_party/kyber-preclangover` | `11d00ff` | KyberSlash fixed, before the Clangover fix |
| `third_party/kyber-fixed` | `3edd5af` | current `main` at time of testing |

**Results from other hardware are very welcome**, especially small Arm cores where DIV is variable-time. Please open an issue with your `results-local/` folder.

## Repository layout

```
scripts/
  setup.sh           fetch the Kyber reference code at the three commits
  run_all.sh         run all experiments
  div_matrix.sh      Exp 1: count DIV/IDIV across gcc/clang × O0..Os
  div_latency.c      Exp 2: IDIV latency vs dividend on this CPU
  ct_harness.c       Exp 4: Valgrind taint harness (crypto_kem_dec)
  dudect_dec.c       Exp 3/5: fixed-vs-random timing test (crypto_kem_dec)
  build_ct.sh, build_dudect.sh
  plot_figures.py
tools/ctgrind-vt/    Valgrind patch + build script + unit test (section 7)
tools/ct-repair/     verify_repair.py, ct_repair_agent.py (G1 proof · G2 ctgrind · G3 ISA), tasks, replay log
framework/           SlashGuard: 11-implementation matrix, ISA scan (5 core models), taint×ISA join,
                     ct_confirm (dual execution), ct_agent, challenge_leak, ci_check, results (section 9)
.github/workflows/   CI: replay checks and known-answer controls
scripts/ctgrind_matrix.sh   reproduce the ctgrind-vt matrix
results/             logs, disassembly, CSVs from the published run
results/samples/     raw per-decapsulation cycle counts (gzip CSV)
figures/             charts used in the video
video/captions.srt   video transcript with timings
```

## Method notes

- **Valgrind taint:** only the secret parts of `sk` are marked undefined: `s` (first `KYBER_INDCPA_SECRETKEYBYTES` bytes) and `z` (last 32 bytes). The public key inside `sk`, which contains the seed ρ, stays defined. This avoids false positives from `gen_matrix`, which only uses public data.
- **Timing test:** class A is one fixed valid ciphertext and class B is random valid ciphertexts from a pool of 4,096, with the class picked by coin flip for each call. Both classes are copied into the same buffer before timing to avoid a cache confound. Timing uses `rdtscp` + `lfence` on a pinned core. Samples are cropped at the 90th percentile, then compared with Welch's t-test, and |t| > 4.5 counts as leakage.
- **Noise:** one early calibration run of the fixed `clang -Os` build gave t = −4.32, close to the threshold. Cloud VMs are noisy, so repeat runs and publish the raw data.
- **Scope:** this covers timing on one cloud x86 VM only. Frequency-scaling effects (Hertzbleed), power and EM leakage are out of scope.

### Correction to the video
The Valgrind table in the video lists a `gcc -O2 -fno-vectorize` row. GCC does not accept `-fno-vectorize`, so that build failed and the row actually showed the previous binary. The correct GCC flag is `-fno-tree-vectorize`. Re-running with it gives **0 errors** for both the pre-fix and fixed code, so the conclusion does not change. `run_all.sh` now uses the right flag for each compiler and stops on build failures.

## References

- D. J. Bernstein, K. Bhargavan, S. Bhasin, A. Chattopadhyay, T. K. Chia, M. J. Kannwischer, F. Kiefer, T. B. Paiva, P. Ravi, G. Tamvada, *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations*, TCHES 2025(2). [eprint 2024/1049](https://eprint.iacr.org/2024/1049) · [kyberslash.cr.yp.to](https://kyberslash.cr.yp.to)
- A. Purnal, *Clangover*: [github.com/antoonpurnal/clangover](https://github.com/antoonpurnal/clangover) · [CVE-2024-37880](https://nvd.nist.gov/vuln/detail/cve-2024-37880)
- O. Reparaz, J. Balasch, I. Verbauwhede, *Dude, is my code constant time?* (dudect), DATE 2017
- Kyber reference implementation: [github.com/pq-crystals/kyber](https://github.com/pq-crystals/kyber)

## License

The scripts, results and figures in this repository are released under the [MIT License](LICENSE). The Kyber reference code is fetched separately by `scripts/setup.sh` and is not included here; it keeps its own license (see [pq-crystals/kyber](https://github.com/pq-crystals/kyber)).

---

Author: Dr. Sathiskumar Jothi · 🎥 [YouTube explainer](https://youtu.be/UEA1OkY4TKk)
