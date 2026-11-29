// Measure latency of a dependent chain of 32-bit IDIV by q=3329 as a function of the dividend.
#include <stdio.h>
#include <stdint.h>
#include <x86intrin.h>
#define REP 64
static inline uint64_t chain(uint32_t x, int64_t xl, int wide){
  unsigned aux; uint64_t t0,t1;
  _mm_lfence(); t0=__rdtscp(&aux); _mm_lfence();
  if(!wide){
    __asm__ volatile(
      ".rept 64\n\t and $0,%%eax\n\t add %1,%%eax\n\t cltd\n\t idivl %2\n\t .endr"
      : : "a"(0),"r"(x),"r"(3329) : "edx","cc");
  } else {
    __asm__ volatile(
      ".rept 64\n\t and $0,%%rax\n\t add %1,%%rax\n\t cqto\n\t idivq %2\n\t .endr"
      : : "a"(0L),"r"(xl),"r"(3329L) : "rdx","cc");
  }
  _mm_lfence(); t1=__rdtscp(&aux);
  return t1-t0;
}
static uint64_t best(uint32_t x,int64_t xl,int wide){uint64_t m=~0ULL;for(int k=0;k<200;k++){uint64_t c=chain(x,xl,wide);if(c<m)m=c;}return m;}
int main(void){
  // 32-bit: all dividends reachable in Kyber poly_tomsg: (2t+1664), t in [0,3328]
  printf("kind,dividend,cycles_per_64\n");
  for(uint32_t t=0;t<3329;t+=8){uint32_t x=2*t+1664; printf("r32,%u,%llu\n",x,(unsigned long long)best(x,0,0));}
  // 64-bit: dividends of growing bit length, to show operand-size dependence
  for(int b=1;b<=62;b++){int64_t xl=((int64_t)1<<b)|1; printf("r64,%d,%llu\n",b,(unsigned long long)best(0,xl,1));}
  return 0;
}
