// Public-data SHA-512 differential test: register-ring V11 versus V12 rotated state.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <chrono>
#include "crypto_core.h"
static uint64_t randstate=0xbada55ca7b2de112ULL;
static uint64_t rnd(){randstate^=randstate<<13;randstate^=randstate>>7;randstate^=randstate<<17;return randstate;}
int main(){
#ifndef V12_ROTATE8
 puts("SKIP: compile -DV12_ROTATE8");return 0;
#else
 constexpr int TESTS=8192;
 for(int sample=0;sample<TESTS;sample++){
  uint64_t schedule[16],ref[16],alt[16],sref[8],salt[8];
  for(int i=0;i<16;i++)ref[i]=alt[i]=schedule[i]=rnd();
  for(int i=0;i<8;i++)sref[i]=salt[i]=rnd();
  // Reference compression always follows the official SHA-512 80-round spec.
  // Avoid compress512_words because the selected build redirects it to V12.
  uint64_t a=sref[0],b=sref[1],c=sref[2],d=sref[3],e=sref[4],f=sref[5],g=sref[6],h=sref[7];
  for(int t=0;t<80;t++){
   uint64_t wt;
   if(t<16)wt=ref[t];
   else {int j=t&15; uint64_t x=ref[(t-15)&15],y=ref[(t-2)&15];
    wt=ref[j]+(ror64(x,1)^ror64(x,8)^(x>>7))+ref[(t-7)&15]+(ror64(y,19)^ror64(y,61)^(y>>6));ref[j]=wt;}
   uint64_t t1=h+(ror64(e,14)^ror64(e,18)^ror64(e,41))+((e&f)^(~e&g))+SHA512K[t]+wt;
   uint64_t t2=(ror64(a,28)^ror64(a,34)^ror64(a,39))+((a&b)^(a&c)^(b&c));
   h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
  }
  const uint64_t after[8]={a,b,c,d,e,f,g,h};
  for(int i=0;i<8;i++)sref[i]+=after[i];
  compress512_rotate8(salt,alt);
  for(int i=0;i<8;i++)if(sref[i]!=salt[i]){printf("FAIL digest sample=%d word=%d\n",sample,i);return 2;}
  for(int i=0;i<16;i++)if(ref[i]!=alt[i]){printf("FAIL schedule sample=%d word=%d\n",sample,i);return 3;}
 }
 printf("[PASS] V12 SHA-512 rotated state matches independent reference: %d 80-round compressions + all schedules\n",TESTS);
 return 0;
#endif
}
