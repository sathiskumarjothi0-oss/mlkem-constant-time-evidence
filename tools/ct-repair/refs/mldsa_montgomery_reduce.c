/* Reference: pq-crystals/dilithium ref/reduce.c (ML-DSA), Q = 8380417, QINV = 58728449.
   On Cortex-M3 this compiles to SMLAL (long multiply-accumulate): variable time. */
#define Q 8380417
#define QINV 58728449
int32_t ref_montgomery_reduce(int64_t a) {
  int32_t t;
  t = (int64_t)(int32_t)a*QINV;
  t = (a - (int64_t)t*Q) >> 32;
  return t;
}
