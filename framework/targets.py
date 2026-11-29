# Build recipes for 9 implementations of the three NIST PQC standards.
# Each target: sources, include dirs, defines, and a C harness body.
import glob, os
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
P = os.environ.get("PQC_ROOT", os.path.join(ROOT, "third_party/pqc"))
K = os.path.join(ROOT, "third_party/kyber-fixed/ref")
PQ = f"{P}/PQClean"
HDR = '#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include <stdio.h>\n#include <valgrind/memcheck.h>\n#define SECRET(p,n) VALGRIND_MAKE_MEM_UNDEFINED((p),(n))\n#define PUBLIC(p,n) VALGRIND_MAKE_MEM_DEFINED((p),(n))\n'
MSG = 'static const uint8_t m[33]="constant-time evidence test msg";\n'

def srcs(d, ex=()):
    return [f for f in sorted(glob.glob(f"{d}/*.c")) if os.path.basename(f) not in ex]

T = {}
# ---------------- ML-KEM-768 ----------------
T["mlkem/pqcrystals-ref"] = dict(alg="ML-KEM-768", inc=[K], defs=["KYBER_K=3"],
  src=[f"{K}/{x}.c" for x in "kem indcpa polyvec poly ntt cbd reduce verify symmetric-shake fips202 randombytes".split()],
  body=HDR+'#include "api.h"\n#include "kem.h"\n#include "params.h"\nint main(void){static uint8_t pk[CRYPTO_PUBLICKEYBYTES],sk[CRYPTO_SECRETKEYBYTES],ct[CRYPTO_CIPHERTEXTBYTES],k1[32],k2[32];\n crypto_kem_keypair(pk,sk); crypto_kem_enc(ct,k1,pk);\n SECRET(sk,KYBER_INDCPA_SECRETKEYBYTES); SECRET(sk+CRYPTO_SECRETKEYBYTES-32,32);\n crypto_kem_dec(k2,ct,sk); PUBLIC(k2,32); PUBLIC(sk,sizeof sk); return memcmp(k1,k2,32)!=0;}\n')
d=f"{PQ}/crypto_kem/ml-kem-768/clean"
T["mlkem/pqclean-clean"] = dict(alg="ML-KEM-768", inc=[d,f"{PQ}/common"], defs=[],
  src=srcs(d)+[f"{PQ}/common/fips202.c",f"{PQ}/common/randombytes.c"],
  body=HDR+'#include "api.h"\nint main(void){static uint8_t pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES],sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES],ct[PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES],k1[32],k2[32];\n PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk,sk); PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct,k1,pk);\n SECRET(sk,1152); SECRET(sk+sizeof sk-32,32);\n PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(k2,ct,sk); PUBLIC(k2,32); PUBLIC(sk,sizeof sk); return memcmp(k1,k2,32)!=0;}\n')
d=f"{P}/mlkem-native"
T["mlkem/mlkem-native"] = dict(alg="ML-KEM-768", inc=[f"{d}/mlkem",f"{d}/test/notrandombytes"],
  defs=["MLK_CONFIG_PARAMETER_SET=768","MLK_CONFIG_NAMESPACE_PREFIX=mlkem","MLK_CONFIG_CT_TESTING_ENABLED"],
  src=[f"{d}/mlkem/mlkem_native.c",f"{d}/test/notrandombytes/notrandombytes.c"],
  body=HDR+'#include "mlkem_native.h"\nint main(void){static uint8_t pk[MLKEM768_PUBLICKEYBYTES],sk[MLKEM768_SECRETKEYBYTES],ct[MLKEM768_CIPHERTEXTBYTES],k1[32],k2[32];\n /* library marks its own secrets (MLK_CT_TESTING_SECRET) */\n if(mlkem_keypair(pk,sk)) return 2; if(mlkem_enc(ct,k1,pk)) return 3; if(mlkem_dec(k2,ct,sk)) return 4;\n PUBLIC(k1,32);PUBLIC(k2,32); return memcmp(k1,k2,32)!=0;}\n')
# ---------------- ML-DSA-65 ----------------
D=f"{P}/dilithium/ref"
T["mldsa/pqcrystals-ref"] = dict(alg="ML-DSA-65", inc=[D], defs=["DILITHIUM_MODE=3"],
  src=[f"{D}/{x}.c" for x in "sign packing polyvec poly ntt reduce rounding symmetric-shake fips202 randombytes".split()],
  body=HDR+'#include "api.h"\n#include "params.h"\n#include "sign.h"\n'+MSG+'int main(void){static uint8_t pk[CRYPTO_PUBLICKEYBYTES],sk[CRYPTO_SECRETKEYBYTES],sig[CRYPTO_BYTES]; size_t sl;\n crypto_sign_keypair(pk,sk);\n SECRET(sk+32,32); SECRET(sk+128,sizeof sk-128);   /* K, s1,s2,t0 secret; rho,tr public */\n crypto_sign_signature(sig,&sl,m,sizeof m,NULL,0,sk); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);\n return crypto_sign_verify(sig,sl,m,sizeof m,NULL,0,pk)!=0;}\n')
d=f"{PQ}/crypto_sign/ml-dsa-65/clean"
T["mldsa/pqclean-clean"] = dict(alg="ML-DSA-65", inc=[d,f"{PQ}/common"], defs=[],
  src=srcs(d)+[f"{PQ}/common/fips202.c",f"{PQ}/common/randombytes.c"],
  body=HDR+'#include "api.h"\n'+MSG+'int main(void){static uint8_t pk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES],sk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES],sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES]; size_t sl;\n PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk,sk);\n SECRET(sk+32,32); SECRET(sk+128,sizeof sk-128);\n PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);\n return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig,sl,m,sizeof m,pk)!=0;}\n')
d=f"{P}/mldsa-native"
T["mldsa/mldsa-native"] = dict(alg="ML-DSA-65", inc=[f"{d}/mldsa",f"{P}/mlkem-native/test/notrandombytes"],
  defs=["MLD_CONFIG_PARAMETER_SET=65","MLD_CONFIG_NAMESPACE_PREFIX=mldsa","MLD_CONFIG_CT_TESTING_ENABLED"],
  src=[f"{d}/mldsa/mldsa_native.c",f"{P}/mlkem-native/test/notrandombytes/notrandombytes.c"],
  body=HDR+'#include "mldsa_native.h"\n'+MSG+'int main(void){static uint8_t pk[MLDSA65_PUBLICKEYBYTES],sk[MLDSA65_SECRETKEYBYTES],sig[MLDSA65_BYTES];\n if(mldsa_keypair(pk,sk)) return 2; if(mldsa_signature(sig,m,sizeof m,NULL,0,sk)) return 3; PUBLIC(sig,sizeof sig);\n return mldsa_verify(sig,m,sizeof m,NULL,0,pk)!=0;}\n')
# ---------------- SLH-DSA (SHAKE-128f) ----------------
S=f"{P}/sphincsplus/ref"
T["slhdsa/sphincsplus-ref"] = dict(alg="SPHINCS+-SHAKE-128f (round 3)", inc=[S], defs=["PARAMS=sphincs-shake-128f"],
  src=[f"{S}/{x}.c" for x in "address randombytes merkle wots wotsx1 utils utilsx1 fors sign fips202 hash_shake thash_shake_simple".split()],
  body=HDR+'#include "api.h"\n'+MSG+'int main(void){static uint8_t pk[CRYPTO_PUBLICKEYBYTES],sk[CRYPTO_SECRETKEYBYTES],sig[CRYPTO_BYTES]; size_t sl;\n crypto_sign_keypair(pk,sk); SECRET(sk,32);  /* SK.seed, SK.prf */\n crypto_sign_signature(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);\n return crypto_sign_verify(sig,sl,m,sizeof m,pk)!=0;}\n')
d=f"{PQ}/crypto_sign/sphincs-shake-128f-simple/clean"
T["slhdsa/pqclean-clean"] = dict(alg="SPHINCS+-SHAKE-128f (round 3)", inc=[d,f"{PQ}/common"], defs=[],
  src=srcs(d)+[f"{PQ}/common/fips202.c",f"{PQ}/common/randombytes.c"],
  body=HDR+'#include "api.h"\n'+MSG+'#define N(x) PQCLEAN_SPHINCSSHAKE128FSIMPLE_CLEAN_##x\nint main(void){static uint8_t pk[N(CRYPTO_PUBLICKEYBYTES)],sk[N(CRYPTO_SECRETKEYBYTES)],sig[N(CRYPTO_BYTES)]; size_t sl;\n N(crypto_sign_keypair)(pk,sk); SECRET(sk,32);\n N(crypto_sign_signature)(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);\n return N(crypto_sign_verify)(sig,sl,m,sizeof m,pk)!=0;}\n')
d=f"{P}/slhdsa-c"
T["slhdsa/slhdsa-c"] = dict(alg="SLH-DSA-SHAKE-128f (FIPS 205)", inc=[d], defs=[],
  src=[f"{d}/{x}.c" for x in "sha2_256 sha2_512 sha3_api sha3_f1600 slh_dsa slh_prehash slh_sha2 slh_shake".split()],
  body=HDR+'#include "slh_dsa.h"\n'+MSG+'static int rbg(uint8_t*x,size_t n){for(size_t i=0;i<n;i++)x[i]=(uint8_t)(i*31+7);return 0;}\nint main(void){const slh_param_t*p=&slh_dsa_shake_128f; static uint8_t pk[32],sk[64],sig[17088],ar[16]; rbg(ar,16);\n slh_keygen(sk,pk,rbg,p); SECRET(sk,32);\n size_t sl=slh_sign(sig,m,sizeof m,NULL,0,sk,ar,p); PUBLIC(sig,sizeof sig); PUBLIC(sk,sizeof sk);\n return slh_verify(m,sizeof m,sig,sl,NULL,0,pk,p)!=1;}\n')

# ---------------- HQC-128 (selected by NIST, March 2025) ----------------
d=f"{PQ}/crypto_kem/hqc-128/clean"
T["hqc/pqclean-clean"] = dict(alg="HQC-128", inc=[d,f"{PQ}/common"], defs=[],
  src=srcs(d)+[f"{PQ}/common/fips202.c",f"{PQ}/common/randombytes.c"],
  body=HDR+'#include "api.h"\n#define N(x) PQCLEAN_HQC128_CLEAN_##x\nint main(void){static uint8_t pk[N(CRYPTO_PUBLICKEYBYTES)],sk[N(CRYPTO_SECRETKEYBYTES)],ct[N(CRYPTO_CIPHERTEXTBYTES)],k1[64],k2[64];\n N(crypto_kem_keypair)(pk,sk); N(crypto_kem_enc)(ct,k1,pk);\n SECRET(sk,40); SECRET(sk+40,16);\n N(crypto_kem_dec)(k2,ct,sk); PUBLIC(k2,64); PUBLIC(sk,sizeof sk); return memcmp(k1,k2,64)!=0;}\n')
# ---------------- Falcon-512 (FN-DSA, draft FIPS 206) ----------------
d=f"{PQ}/crypto_sign/falcon-512/clean"
T["falcon/pqclean-clean"] = dict(alg="Falcon-512", inc=[d,f"{PQ}/common"], defs=[],
  src=srcs(d)+[f"{PQ}/common/fips202.c",f"{PQ}/common/randombytes.c"],
  body=HDR+'#include "api.h"\n'+MSG+'#define N(x) PQCLEAN_FALCON512_CLEAN_##x\nint main(void){static uint8_t pk[N(CRYPTO_PUBLICKEYBYTES)],sk[N(CRYPTO_SECRETKEYBYTES)],sig[N(CRYPTO_BYTES)]; size_t sl;\n N(crypto_sign_keypair)(pk,sk); SECRET(sk+1,sizeof sk-1);  /* f, g, F */\n N(crypto_sign_signature)(sig,&sl,m,sizeof m,sk); PUBLIC(sig,sizeof sig); PUBLIC(&sl,sizeof sl); PUBLIC(sk,sizeof sk);\n return N(crypto_sign_verify)(sig,sl,m,sizeof m,pk)!=0;}\n')

# Secret components of sk: name -> (offset, length). Native libraries mark their own secrets.
REGIONS = {
  "hqc/pqclean-clean": {'seed (x,y)':(0,40),'sigma':(40,16)},
  "falcon/pqclean-clean": {'f':(1,384),'g':(385,384),'F':(769,512)},
  "mlkem/pqcrystals-ref": {'s (indcpa sk)':(0,1152),'z':(2368,32)},
  "mlkem/pqclean-clean": {'s (indcpa sk)':(0,1152),'z':(2368,32)},
  "mldsa/pqcrystals-ref": {'K':(32,32),'s1':(128,640),'s2':(768,768),'t0':(1536,2496)},
  "mldsa/pqclean-clean": {'K':(32,32),'s1':(128,640),'s2':(768,768),'t0':(1536,2496)},
  "slhdsa/sphincsplus-ref": {'SK.seed':(0,16),'SK.prf':(16,16)},
  "slhdsa/pqclean-clean": {'SK.seed':(0,16),'SK.prf':(16,16)},
  "slhdsa/slhdsa-c": {'SK.seed':(0,16),'SK.prf':(16,16)},
}
