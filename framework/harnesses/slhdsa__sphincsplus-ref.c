#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "api.h"
static const uint8_t m[33]="constant-time evidence test msg";
int main(void){static uint8_t pk[CRYPTO_PUBLICKEYBYTES],sk[CRYPTO_SECRETKEYBYTES],sig[CRYPTO_BYTES]; size_t sl;
 crypto_sign_keypair(pk,sk); SECRET(sk,32);  /* SK.seed, SK.prf */
 crypto_sign_signature(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);
 return crypto_sign_verify(sig,sl,m,sizeof m,pk)!=0;}
