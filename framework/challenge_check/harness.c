#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include "params.h"
#include "poly.h"
poly C;   /* global: fixed address, easy to find in the trace */
int main(int argc,char**argv){ uint8_t seed[CTILDEBYTES]; for(int i=0;i<CTILDEBYTES;i++) seed[i]=(uint8_t)(i*37+atoi(argv[1]));
  poly_challenge(&C, seed); printf("BASE %p\n",(void*)C.coeffs); for(int i=0;i<N;i++) printf("%d ",C.coeffs[i]); printf("\n"); return 0; }
