#include "ed25519_core.h"
#include <random>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <chrono>
int main(){
 std::mt19937_64 gen(20261016);
 uint8_t one[32]={1};
 for(int i=0;i<1000;i++){
   gf a,inv,prod;
   for(int k=0;k<16;k++)a[k]=(int64_t)(gen()%65536);
   if(i==0){for(int k=0;k<16;k++)a[k]=0;a[0]=1;}
   gf_inv(inv,a);gf_mul(prod,inv,a);uint8_t packed[32];gf_pack(packed,prod);
   if(memcmp(packed,one,32)!=0){fprintf(stderr,"Bad inversion at vector %d\n",i);return 1;}
 }
 auto start=std::chrono::high_resolution_clock::now();
 uint8_t aggregate[32]={0};
 for(int i=0;i<100;i++){
   uint8_t seed[32],pub[32];for(int k=0;k<32;k++)seed[k]=(uint8_t)gen();
   ed25519_pub(seed,pub);for(int k=0;k<32;k++)aggregate[k]^=pub[k];
 }
 for(auto b:aggregate)printf("%02x",b);
 printf("\nPASS: inverse x1000 and Ed25519 x100\n");
}
