// CPU speed only to sanity-check the structure; not a prediction of RTX 4060 throughput.
#include "ed25519_core.h"
#include <chrono>
#include <vector>
#include <iostream>
#include <random>
int main(){
#ifndef V9_ED_COMB
 return 2;
#endif
 std::mt19937_64 rng(1234567);std::vector<uint8_t> v(32*64);
 for(auto &b:v)b=(uint8_t)rng();
 std::vector<uint8_t> s(v.size());for(int i=0;i<64;i++)ed25519_clamp_seed(&v[i*32],&s[i*32]);
 for(int method=0;method<2;method++){
  auto a=std::chrono::steady_clock::now();unsigned checksum=0;
  for(int i=0;i<64;i++){
   gf p[4];if(method==0)ge_scalarmult_base_w4(p,&s[i*32]);else ge_scalarmult_base_comb(p,&s[i*32]);
   uint8_t packed[32];ge_pack(packed,p);checksum+=packed[0];
  }
  double elapsed=std::chrono::duration<double>(std::chrono::steady_clock::now()-a).count();
  std::cout<<(method?"V9 comb":"V8 w4")<<" CPU benchmark: "<<elapsed<<" sec for 64 points; checksum="<<checksum<<"\n";
 }
}
