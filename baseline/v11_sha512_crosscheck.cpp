// V11 SHA512 fixed 64-byte HMAC block vs V10 general register ring.
// All inputs are fixed public test material, no mnemonic secrets.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include "crypto_core.h"
static uint64_t state=0xabcd9876fedc4321ULL;
static uint64_t next(){state^=state<<13;state^=state>>7;state^=state<<17;return state;}
int main(){
#ifndef V11_FIXED64
 puts("SKIP: compile with -DV11_FIXED64");return 0;
#else
 for(int k=0;k<4096;k++){
  uint64_t data[8],ref[8],test[8],w[16];
  for(int i=0;i<8;i++){data[i]=next();ref[i]=test[i]=next();w[i]=data[i];}
  w[8]=0x8000000000000000ULL;for(int i=9;i<15;i++)w[i]=0;w[15]=1536ULL;
  compress512_words(ref,w);compress512_fixed64(test,data);
  for(int i=0;i<8;i++)if(ref[i]!=test[i]){fprintf(stderr,"FAIL SHA512 fixed64: k=%d word=%d\n",k,i);return 2;}
 }
 puts("PASS: SHA512 specialized fixed-64 compression matches V10 on 4096 random states");
 return 0;
#endif
}
