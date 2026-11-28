// SHA256 register-ring independent compression regression.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "crypto_core.h"
#include "sha256_register_ring.h"
static uint64_t s=0xff0e1d2c3b4a5968ULL;
static uint32_t rnd(){s^=s<<13;s^=s>>7;s^=s<<17;return (uint32_t)s;}
static void reference(uint32_t *state,const uint8_t *block){
 uint32_t w[16];for(int i=0;i<16;i++)w[i]=load32(block+4*i);
 uint32_t a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
 for(int t=0;t<64;t++){
  uint32_t wt;if(t<16)wt=w[t];else{
   int j=t&15;uint32_t x=w[(t-15)&15],y=w[(t-2)&15];
   wt=w[j]+(ror32(x,7)^ror32(x,18)^(x>>3))+w[(t-7)&15]+(ror32(y,17)^ror32(y,19)^(y>>10));w[j]=wt;
  }
  uint32_t T1=h+(ror32(e,6)^ror32(e,11)^ror32(e,25))+((e&f)^(~e&g))+SHA256K[t]+wt;
  uint32_t T2=(ror32(a,2)^ror32(a,13)^ror32(a,22))+((a&b)^(a&c)^(b&c));
  h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2;
 }
 state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
}
int main(){
 for(int k=0;k<4000;k++){
  uint8_t msg[64];for(auto &m:msg)m=(uint8_t)rnd();
  uint32_t a[8],b[8];for(int j=0;j<8;j++)a[j]=b[j]=rnd();
  reference(a,msg);
  compress256_reg_ring(b,msg);
  if(memcmp(a,b,sizeof(a))){fprintf(stderr,"SHA256 ring mismatch case %d\n",k);return 1;}
 }
 printf("PASS: SHA256 register ring matches independent reference on 4000 states\n");
 return 0;
}
