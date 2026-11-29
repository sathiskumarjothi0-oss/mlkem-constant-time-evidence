#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "api.h"
#include "kem.h"
#include "params.h"
int main(void){static uint8_t pk[CRYPTO_PUBLICKEYBYTES],sk[CRYPTO_SECRETKEYBYTES],ct[CRYPTO_CIPHERTEXTBYTES],k1[32],k2[32];
 crypto_kem_keypair(pk,sk); crypto_kem_enc(ct,k1,pk);
 SECRET(sk,KYBER_INDCPA_SECRETKEYBYTES); SECRET(sk+CRYPTO_SECRETKEYBYTES-32,32);
 crypto_kem_dec(k2,ct,sk); PUBLIC(k2,32); PUBLIC(sk,sizeof sk); return memcmp(k1,k2,32)!=0;}
