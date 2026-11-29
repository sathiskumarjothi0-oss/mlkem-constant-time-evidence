// dudect-style fixed-vs-random leakage test on crypto_kem_dec (decapsulation).
// Class 0: the same ciphertext every time.  Class 1: a fresh random valid ciphertext.
// Classes are interleaved randomly; Welch's t-test on cycle counts (cropped at percentiles).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <x86intrin.h>
#include "api.h"
#include "kem.h"
#define POOL 4096
static int cmpu(const void*a,const void*b){uint64_t x=*(uint64_t*)a,y=*(uint64_t*)b;return x<y?-1:x>y;}
int main(int argc,char**argv){
  long N = argc>1? atol(argv[1]) : 200000;
  static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], k[CRYPTO_BYTES];
  static uint8_t ct[POOL][CRYPTO_CIPHERTEXTBYTES];
  crypto_kem_keypair(pk, sk);
  for(int i=0;i<POOL;i++) crypto_kem_enc(ct[i], k, pk);
  uint64_t *t = malloc(N*sizeof *t); uint8_t *c = malloc(N);
  srand(12345);
  for(long i=0;i<N;i++){
    c[i] = rand()&1;
    static uint8_t in[CRYPTO_CIPHERTEXTBYTES];
    memcpy(in, c[i] ? ct[1 + rand()%(POOL-1)] : ct[0], sizeof in); // same buffer for both classes (avoid cache confound)
    unsigned aux; _mm_lfence(); uint64_t a=__rdtscp(&aux);
    crypto_kem_dec(k, in, sk);
    uint64_t b=__rdtscp(&aux); _mm_lfence(); t[i]=b-a;
  }
  // crop: keep measurements below the 90th percentile of all samples (dudect-style)
  uint64_t *s = malloc(N*sizeof *s); memcpy(s,t,N*sizeof *s); qsort(s,N,sizeof *s,cmpu);
  uint64_t thr = s[(long)(0.90*N)];
  double n[2]={0},m[2]={0},M2[2]={0};
  for(long i=0;i<N;i++){ if(t[i]>thr) continue; int g=c[i]; n[g]++; double d=t[i]-m[g]; m[g]+=d/n[g]; M2[g]+=d*(t[i]-m[g]); }
  double v0=M2[0]/(n[0]-1), v1=M2[1]/(n[1]-1);
  double tt=(m[0]-m[1])/sqrt(v0/n[0]+v1/n[1]);
  printf("N=%ld  mean_fixed=%.1f  mean_random=%.1f  diff=%.1f cycles  t=%.2f  -> %s\n",
         N,m[0],m[1],m[1]-m[0],tt, fabs(tt)>4.5?"LEAKAGE DETECTED (|t|>4.5)":"no leakage detected (|t|<=4.5)");
  FILE*f=fopen(argc>2?argv[2]:"samples.csv","w"); fprintf(f,"class,cycles\n"); for(long i=0;i<N;i++) fprintf(f,"%d,%llu\n",c[i],(unsigned long long)t[i]); fclose(f);
  return 0;
}
