// TIMECOP-style check: mark the secret key as "undefined" for Valgrind memcheck.
// Any branch or memory index that depends on it is reported.
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"
#include "kem.h"
#include "params.h"
int main(void){
  uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES], k1[CRYPTO_BYTES], k2[CRYPTO_BYTES];
  crypto_kem_keypair(pk, sk);
  crypto_kem_enc(ct, k1, pk);
  // sk = s (secret) || pk (public: contains seed rho) || H(pk) || z (secret)
  VALGRIND_MAKE_MEM_UNDEFINED(sk, KYBER_INDCPA_SECRETKEYBYTES);
  VALGRIND_MAKE_MEM_UNDEFINED(sk + CRYPTO_SECRETKEYBYTES - KYBER_SYMBYTES, KYBER_SYMBYTES);
  crypto_kem_dec(k2, ct, sk);
  VALGRIND_MAKE_MEM_DEFINED(k2, sizeof k2);         // declassify output for comparison
  VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
  printf("shared secrets match: %s\n", memcmp(k1,k2,CRYPTO_BYTES)?"NO":"yes");
  return 0;
}
