#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "api.h"
static const uint8_t m[33]="constant-time evidence test msg";
int main(void){static uint8_t pk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES],sk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES],sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES]; size_t sl;
 PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk,sk);
 SECRET(sk+32,32); SECRET(sk+128,sizeof sk-128);
 PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);
 return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig,sl,m,sizeof m,pk)!=0;}
