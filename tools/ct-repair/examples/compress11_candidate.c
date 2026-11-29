/* AI-proposed candidate (written by Claude in this session).
   Goal: same output as ref_compress11 for every input, using only 32-bit
   arithmetic whose operands stay below 2^16 where they meet a multiplier,
   so no UMULL/SMULL (64-bit) multiply is needed on 32-bit Arm cores, and
   no division.  Method: estimate the quotient with a short reciprocal,
   then fix it with branch-free conditional corrections. */
#include <stdint.h>
uint16_t cand_compress11(int16_t c) {
  uint16_t t16 = (uint16_t)c;
  t16 += ((int16_t)t16 >> 15) & 3329;        /* 16-bit wrap, as in the ref */
  uint32_t t = t16;                          /* t in [0, q)               */
  uint32_t a  = (t << 11) + 1664;             /* want floor(a / q), a < 2^23 */
  uint32_t ah = a >> 8;                       /* < 2^15: safe 16-bit operand */
  uint32_t qe = (ah * 20159u) >> 18;          /* floor(2^26/q): never above a/q */
  uint32_t r  = a - qe * 3329u;               /* remainder estimate, >= 0    */
  /* two branch-free corrections: if r >= q then qe++, r -= q */
  for (int i = 0; i < 2; i++) {
    uint32_t ge = (uint32_t)(-(int32_t)((r - 3329u) >> 31 ^ 1)) ; /* all-ones if r>=q */
    qe += ge & 1u;
    r  -= ge & 3329u;
  }
  return (uint16_t)(qe & 0x7ff);
}
