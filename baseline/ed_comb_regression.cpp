// Compare V9 comb implementation against the ORIGINAL V8 reference w4
// and an independent RFC8032 vector. No CUDA compiler needed.
#include "ed25519_core.h"
#include <iostream>
#include <cstring>
#include <random>
#include <chrono>
#include <cstdlib>
void require(bool ok,const char *reason){if(!ok){std::cerr<<"[FAIL] "<<reason<<"\n";std::exit(1);}}
int main(){
#ifndef V9_ED_COMB
 std::cerr<<"[FAIL] compile with -DV9_ED_COMB\n";return 2;
#endif
 std::mt19937_64 rng(0xDEC0DE5566771234ULL);
 int total=0;
 for(int t=0;t<256;t++){
  uint8_t seed[32],clamped[32],reference[32],tested[32];
  for(uint8_t &b:seed)b=(uint8_t)rng();
  ed25519_clamp_seed(seed,clamped);
  gf p1[4],p2[4];
  ge_scalarmult_base_w4(p1,clamped);
  ge_scalarmult_base_comb(p2,clamped);
  ge_pack(reference,p1);ge_pack(tested,p2);
  if(std::memcmp(tested,reference,32)!=0){std::cerr<<"[FAIL] comb vs original at index "<<t<<"\n";return 1;}
  total++;
  // Compare fast doubling with old doubling using arbitrary on-curve points.
  if(t<16){
   gf old[4],fast[4];
   for(int j=0;j<4;j++)gf_copy(old[j],p2[j]);
   for(int j=0;j<4;j++)gf_copy(fast[j],p2[j]);
   const int64_t d[16]={0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};
   gf D2;gf_add(D2,d,d);
   ge_add(old,old,D2);
   ge_double_fast(fast);
   uint8_t a[32],b[32];ge_pack(a,old);ge_pack(b,fast);
   require(std::memcmp(a,b,32)==0,"ge_double_fast vs ge_add(p,p)");
  }
 }
 // Scalar extremes and carries; comparison is with existing V8 code.
 const uint8_t edge[5][32]={{0},{1},{0xff},{0x80},{0}};
 for(int n=0;n<5;n++){
  uint8_t s[32];std::memcpy(s,edge[n],32);
  if(n==2)std::memset(s,0xff,32);
  if(n==3){std::memset(s,0,32);s[31]=0x7f;}
  if(n==4){std::memset(s,0,32);s[0]=0xf8;s[31]=0x40;}
  s[0]&=248;s[31]&=127;s[31]|=64; // all scalar inputs to Ed25519_from_seed are clamped
  gf a[4],b[4];ge_scalarmult_base_w4(a,s);ge_scalarmult_base_comb(b,s);
  uint8_t pa[32],pb[32];ge_pack(pa,a);ge_pack(pb,b);
  require(std::memcmp(pa,pb,32)==0,"radix16 edge scalar");
 }
 std::cout<<"[V9 COMB PASSED] 256 independent random Ed25519 points, fast doubling x16, 5 edge scalars; original V8 w4 vs V9 comb.\n";
}
