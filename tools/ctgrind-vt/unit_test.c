#include <stdio.h>
#include <math.h>
#include <stdint.h>
#include <valgrind/memcheck.h>
__attribute__((noinline)) uint32_t sdiv(uint32_t a, uint32_t b){ return a / b; }
__attribute__((noinline)) uint32_t smul(uint32_t a, uint32_t b){ return a * b; }
__attribute__((noinline)) double   ssqrt(double a){ return sqrt(a); }
__attribute__((noinline)) double   sfdiv(double a, double b){ return a / b; }
int main(void){
  volatile uint32_t secret = 1234, pub = 7, q = 3329; volatile double ds = 2.0;
  uint32_t s = secret; double d = ds;
  VALGRIND_MAKE_MEM_UNDEFINED(&s, sizeof s);
  VALGRIND_MAKE_MEM_UNDEFINED(&d, sizeof d);
  uint32_t r1 = sdiv(s, q);        /* expect: DIV report        */
  uint32_t r2 = sdiv(pub, q);      /* expect: nothing (public)  */
  uint32_t r3 = smul(s, q);        /* expect: MUL report only with mul class */
  double   r4 = ssqrt(d);          /* expect: SQRT report       */
  double   r5 = sfdiv(d, 3.0);     /* expect: FDIV report       */
  uint32_t r6 = r1 + 1;            /* taint must survive the DIV report */
  VALGRIND_MAKE_MEM_DEFINED(&r2, sizeof r2);
  volatile uint32_t sink = r1 ^ r2 ^ r3 ^ (uint32_t)r4 ^ (uint32_t)r5;
  if (r6 & 1) sink++;              /* expect: Cond report (taint propagated) */
  return 0;
}
