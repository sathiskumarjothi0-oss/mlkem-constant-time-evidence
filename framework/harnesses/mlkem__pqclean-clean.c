#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "api.h"
int main(void){static uint8_t pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES],sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES],ct[PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES],k1[32],k2[32];
 PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk,sk); PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct,k1,pk);
 SECRET(sk,1152); SECRET(sk+sizeof sk-32,32);
 PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(k2,ct,sk); PUBLIC(k2,32); PUBLIC(sk,sizeof sk); return memcmp(k1,k2,32)!=0;}
