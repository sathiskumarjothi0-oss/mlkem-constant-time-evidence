#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "api.h"
#define N(x) PQCLEAN_HQC128_CLEAN_##x
int main(void){static uint8_t pk[N(CRYPTO_PUBLICKEYBYTES)],sk[N(CRYPTO_SECRETKEYBYTES)],ct[N(CRYPTO_CIPHERTEXTBYTES)],k1[64],k2[64];
 N(crypto_kem_keypair)(pk,sk); N(crypto_kem_enc)(ct,k1,pk);
 SECRET(sk,40); SECRET(sk+40,16);
 N(crypto_kem_dec)(k2,ct,sk); PUBLIC(k2,64); PUBLIC(sk,sizeof sk); return memcmp(k1,k2,64)!=0;}
