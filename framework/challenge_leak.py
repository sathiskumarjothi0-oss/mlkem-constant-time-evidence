#!/usr/bin/env python3
"""How much of a REJECTED ML-DSA challenge does a memory-address observer learn from SampleInBall?

Reference code (dilithium ref/poly.c poly_challenge, same in PQClean):
    for (i = N-TAU; i < N; ++i) { do b = byte; while (b > i);
                                  c[i] = c[b]; c[b] = +-1; }
The read and the write of c[b] go to a secret-indexed address. For an accepted signature c is
public. For a rejected attempt it is never published, and Zhou et al. (2025) recover keys from
rejected challenges combined with power leakage. This script measures what an observer who sees
only the address granularity G (bytes) of each c[b] access learns about the rejected challenge.

Exact facts used:
  * b_k is uniform on [0, i_k] and independent across k (rejection sampling on a XOF).
  * The observed trace T is the sequence of blocks floor(4*b_k / G) (coefficients are int32).
  * Given T the b_k stay independent, each uniform on its block intersected with [0, i_k];
    this gives exact posterior samples.
  * Signs are stored values, never addresses: TAU bits of c are never revealed by T.
  * A nonzero coefficient is never cleared (c[b] is always set to +-1), so below position N-TAU
    the support is exactly the set of distinct b_k. Given T, the low blocks are independent, and
    each low block's support is the distinct set of m uniform draws from its `per` slots:
    its entropy has a closed form.
Bounds on the remaining support entropy H(S|T), averaged over traces:
  lower: H(S_low | T)                       (exact; S_low is a function of S)
  upper: H(S_low | T) + sum_{j high} h(P[j in S | T])   (sub-additivity; P from exact posterior samples)
"""
import json, math, random, sys

N = 256
PARAMS = {"ML-DSA-44": 39, "ML-DSA-65": 49, "ML-DSA-87": 60}


def H(ps):
    return -sum(p * math.log2(p) for p in ps if p > 0)


def hb(p):
    return 0.0 if p <= 0 or p >= 1 else -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def distinct_set_entropy(m, q):
    """Entropy of the set of distinct values among m uniform draws from q slots."""
    if m == 0: return 0.0
    S2 = [[0] * (q + 1) for _ in range(m + 1)]; S2[0][0] = 1
    for a in range(1, m + 1):
        for d in range(1, q + 1): S2[a][d] = d * S2[a - 1][d] + S2[a - 1][d - 1]
    h = 0.0
    for d in range(1, min(m, q) + 1):
        pd = math.comb(q, d) * math.factorial(d) * S2[m][d] / q ** m
        if pd > 0: h -= pd * math.log2(pd / math.comb(q, d))
    return h


def sample_in_ball(bs, tau):
    c = [0] * N
    for k, i in enumerate(range(N - tau, N)):
        b = bs[k]; c[i] = c[b]; c[b] = 1
    return c


def analyse(tau, G, trials, post, rng):
    per = max(1, G // 4)                         # coefficients per observed block
    steps = list(range(N - tau, N))
    HT = 0.0                                     # exact H(T)
    for i in steps:
        n = i + 1; HT += H([min(per, n - s) / n for s in range(0, n, per)])
    HS = math.log2(math.comb(N, tau))
    low_end = ((N - tau) // per) * per            # blocks entirely below every i_k
    lows, ups = [], []
    for _ in range(trials):
        bs = [rng.randint(0, i) for i in steps]
        blocks = [b // per for b in bs]
        lo = sum(distinct_set_entropy(blocks.count(L), per) for L in range(low_end // per)) if per > 1 else 0.0
        cnt = [0] * N
        for _ in range(post):
            bp = [rng.randint(L * per, min(L * per + per - 1, i)) for L, i in zip(blocks, steps)]
            for j, v in enumerate(sample_in_ball(bp, tau)):
                cnt[j] += v
        lows.append(lo); ups.append(min(HS, lo + sum(hb(x / post) for x in cnt[low_end:])))
    mean = lambda v: sum(v) / len(v)
    sd = lambda v: (sum((u - mean(v)) ** 2 for u in v) / max(1, len(v) - 1)) ** 0.5
    lo, up = max(mean(lows), HS - HT), mean(ups)      # H(S|T) >= H(S) - H(T) as well
    return {"tau": tau, "granularity_bytes": G, "H_c_bits": round(HS + tau, 1), "H_support_bits": round(HS, 1),
            "H_trace_bits": round(HT, 1),
            "remaining_support_lower": round(lo, 1), "remaining_support_upper": round(up, 1),
            "sd_lower": round(sd(lows), 1), "sd_upper": round(sd(ups), 1),
            "leaked_support_bits_range": [round(HS - up, 1), round(HS - lo, 1)],
            "remaining_c_bits_range": [round(lo + tau, 1), round(up + tau, 1)],
            "trials": trials, "posterior_samples": post}


def main():
    rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
    out = []
    for name, tau in PARAMS.items():
        for G in (4, 32, 64, 128, 4096):
            r = analyse(tau, G, trials=3 if G in (4, 4096) else 20, post=4000, rng=rng); r["param"] = name; out.append(r)
            print(json.dumps(r), flush=True)
    json.dump(out, open("challenge_leak.json", "w"), indent=1)


if __name__ == "__main__":
    main()
