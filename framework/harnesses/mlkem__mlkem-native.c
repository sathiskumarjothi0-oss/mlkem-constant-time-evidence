#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <valgrind/memcheck.h>
#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))
#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))
#include "mlkem_native.h"
int main(void){static uint8_t pk[MLKEM768_PUBLICKEYBYTES],sk[MLKEM768_SECRETKEYBYTES],ct[MLKEM768_CIPHERTEXTBYTES],k1[32],k2[32];
 /* library marks its own secrets (MLK_CT_TESTING_SECRET) */
 if(mlkem_keypair(pk,sk)) return 2; if(mlkem_enc(ct,k1,pk)) return 3; if(mlkem_dec(k2,ct,sk)) return 4;
 PUBLIC(k1,32);PUBLIC(k2,32); return memcmp(k1,k2,32)!=0;}
