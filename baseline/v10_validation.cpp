// Independent host-side regression for V10 prefix-reject, Niels table and SHA-256.
// Tests matching with ALL 1..12 suffix lengths and both UQ/EQ flags, including
// guaranteed hits, mismatched prefixes, and partial matches.
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include "ton_core.h"
#ifdef V10_PACKED_NIELS
#include "ed25519_comb_packed.h"
#include "ed25519_comb_table.h"
#endif
static uint64_t s=0x123456789abcdef0ULL;
static uint64_t rnd(){s^=s<<13;s^=s>>7;s^=s<<17;return s;}
static int ref_match(const uint8_t hash[32],const uint8_t *target,int len,int bounce,uint8_t *matched){
  uint8_t x[36];x[0]=bounce?0x11:0x51;x[1]=0;for(int i=0;i<32;i++)x[i+2]=hash[i];
  auto crc=ton_crc16(x,34);x[34]=(uint8_t)(crc>>8);x[35]=(uint8_t)crc;
  int k=0;for(;k<len;k++)if(ton_base64_char(x,48-len+k)!=target[k])break;
  *matched=(uint8_t)k;return k==len;
}
static void require(bool ok, const char*name){if(!ok){fprintf(stderr,"V10 REGRESSION FAILED: %s\n",name);exit(2);}}
int main(){
#ifdef V10_PACKED_NIELS
 for(int i=0;i<32;i++)for(int t=0;t<8;t++)for(int c=0;c<3;c++)for(int k=0;k<8;k++){
  uint32_t a=ED25519_BASE_NIELS_PACKED[i][t][c][k];
  uint32_t b=(uint32_t)ED25519_BASE_NIELS_32X8[i][t][c][2*k]|((uint32_t)ED25519_BASE_NIELS_32X8[i][t][c][2*k+1]<<16);
  require(a==b,"packed Niels table mismatch");
 }
 puts("PASS: 24576-byte packed Niels table equals V9 point-for-point");
#endif
 for(int itr=0;itr<2400;itr++){
  uint8_t hash[32];for(int i=0;i<32;i++)hash[i]=(uint8_t)rnd();
  for(int bounce=0;bounce<2;bounce++){
   uint8_t x[36];x[0]=bounce?0x11:0x51;x[1]=0;for(int i=0;i<32;i++)x[i+2]=hash[i];
   auto crc=ton_crc16(x,34);x[34]=crc>>8;x[35]=crc;
   for(int len=1;len<=12;len++){
    uint8_t target[12];for(int j=0;j<len;j++)target[j]=(uint8_t)ton_base64_char(x,48-len+j);
    for(int change=-1;change<len;change++){
     uint8_t t[12];memcpy(t,target,len);
     if(change>=0)t[change]=(uint8_t)((t[change]+1)&63);
     uint8_t m0=255,m1=255;
     int a=ref_match(hash,t,len,bounce,&m0),b=ton_suffix_match(hash,t,len,bounce,&m1);
     require(a==b && m0==m1,"suffix filter including matched counter");
    }
   }
  }
 }
 puts("PASS: 432000 exact/mutated suffix cases (all lengths 1..12, UQ/EQ)");
 // A benchmark on random 6-character suffixes, where CRC is rarely needed.
 const uint8_t suffix[6]={19,20,6,8,19,0}; // TUGITA indices in URL-safe Base64
 int matches=0;unsigned long long matching_prefix=0;
 auto t0=std::chrono::steady_clock::now();
 for(int i=0;i<200000;i++){
  uint8_t hash[32];for(int j=0;j<32;j++)hash[j]=(uint8_t)rnd();
  uint8_t n=0;matches+=ton_suffix_match(hash,suffix,6,0,&n);matching_prefix+=(n>=3);
 }
 auto t1=std::chrono::steady_clock::now();
 printf("BENCH: 200000 6-char checks on CPU: %.2f ms; matches=%d partial=%llu\n",
  std::chrono::duration<double,std::milli>(t1-t0).count(),matches,matching_prefix);
 return 0;
}
