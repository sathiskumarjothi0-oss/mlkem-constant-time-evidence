/* Reference semantics (the specification): Kyber 11-bit compression of one
   coefficient, exactly as in pq-crystals/kyber ref/polyvec.c (fixed version).
   Input: a reduced coefficient c in [-(q-1)/2, (q-1)/2]. Output: 11 bits. */
#include <stdint.h>
uint16_t ref_compress11(int16_t c) {
  uint16_t t = (uint16_t)c;
  t += ((int16_t)t >> 15) & 3329;
  uint64_t d0 = t;
  d0 <<= 11; d0 += 1664; d0 *= 645084; d0 >>= 31;   /* 64-bit multiply on a secret */
  return (uint16_t)(d0 & 0x7ff);
}
