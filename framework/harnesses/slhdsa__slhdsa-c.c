#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "slh_dsa.h"
static const uint8_t m[33]="constant-time evidence test msg";
static int rbg(uint8_t*x,size_t n){for(size_t i=0;i<n;i++)x[i]=(uint8_t)(i*31+7);return 0;}
int main(void){const slh_param_t*p=&slh_dsa_shake_128f; static uint8_t pk[32],sk[64],sig[17088],ar[16]; rbg(ar,16);
 slh_keygen(sk,pk,rbg,p); SECRET(sk,32);
 size_t sl=slh_sign(sig,m,sizeof m,NULL,0,sk,ar,p); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);
 return slh_verify(m,sizeof m,sig,sl,NULL,0,pk,p)!=1;}
