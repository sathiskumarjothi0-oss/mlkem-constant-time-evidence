#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "api.h"
static const uint8_t m[33]="constant-time evidence test msg";
#define N(x) PQCLEAN_FALCON512_CLEAN_##x
int main(void){static uint8_t pk[N(CRYPTO_PUBLICKEYBYTES)],sk[N(CRYPTO_SECRETKEYBYTES)],sig[N(CRYPTO_BYTES)]; size_t sl;
 N(crypto_sign_keypair)(pk,sk); SECRET(sk+1,sizeof sk-1);  /* f, g, F */
 N(crypto_sign_signature)(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(&sl,sizeof sl); PUBLIC(sk,sizeof sk);
 return N(crypto_sign_verify)(sig,sl,m,sizeof m,pk)!=0;}
