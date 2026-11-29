#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "mldsa_native.h"
static const uint8_t m[33]="constant-time evidence test msg";
int main(void){static uint8_t pk[MLDSA65_PUBLICKEYBYTES],sk[MLDSA65_SECRETKEYBYTES],sig[MLDSA65_BYTES];
 if(mldsa_keypair(pk,sk)) return 2; if(mldsa_signature(sig,m,sizeof m,NULL,0,sk)) return 3; PUBLIC(sig,sizeof sig);
 return mldsa_verify(sig,m,sizeof m,NULL,0,pk)!=0;}
