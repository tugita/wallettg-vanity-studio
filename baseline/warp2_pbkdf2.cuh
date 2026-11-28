#pragma once
// V19.2: complete 2048-iteration PBKDF2-HMAC-SHA512 pipeline, two CUDA lanes per candidate.
// PBKDF2 U1 is calculated in the preparation kernel, using the original verified SHA512.
// U2..U2048 run through WARP2 inner & outer SHA512 compression (4094 compression calls).
// Result is converted to BIP39 seed (big-endian), then SLIP10 derives Ed25519 seed.
#include "warp2_sha512.cuh"
struct V192Prepared {uint64_t inner[8],outer[8],u1[8];};
static_assert(sizeof(V192Prepared)==192,"incorrect PBKDF2 context packing");

// Exact copy of V17.6 entropy and mnemonic protocol; no variation of candidate mapping.
__global__ void derive_prepare_warp2_kernel(const uint8_t* master,uint64_t first,
                                            uint8_t* entropy_out,V192Prepared* prep,int n,int deterministic){
 const int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);
 if(i>=n)return;
 uint8_t ent[16];
 if(deterministic){
  uint64_t k=first+(uint64_t)i;
  if(k==0){for(int j=0;j<16;j++)ent[j]=0;}
  else{
   uint8_t msg[24]={'W','T','G','-','V','4','-','T','E','S','T','-','D','A','T','A',0,0,0,0,0,0,0,0};
   for(int j=0;j<8;j++)msg[16+j]=(uint8_t)(k>>(56-8*j));
   uint8_t digest[32];sha256_short(msg,24,digest);
   for(int j=0;j<16;j++)ent[j]=digest[j];
  }
 }else{
  uint8_t msg[16]={'W','T','G','-','V','3','-','1',0,0,0,0,0,0,0,0};
  uint64_t k=first+(uint64_t)i;
  for(int j=0;j<8;j++)msg[8+j]=(uint8_t)(k>>(j*8));
  uint8_t derived[64];hmac512(master,32,msg,16,derived);
  for(int j=0;j<16;j++)ent[j]=derived[j];
 }
 uint8_t phrase[128];int plen;make_mnemonic(ent,phrase,plen);
 Hmac512 ctx;hmac512_init(ctx,phrase,plen);
 uint64_t u1[8];hmac512_bip39_u1(ctx,u1);
 for(int j=0;j<8;j++){
  prep[i].inner[j]=ctx.inner[j];
  prep[i].outer[j]=ctx.outer[j];
  prep[i].u1[j]=u1[j];
 }
 for(int j=0;j<16;j++)entropy_out[(size_t)i*16+j]=ent[j];
}

__device__ __forceinline__ void v192_pbkdf2_lanes(const V192Prepared* prep,
                                                   int i,bool hi,unsigned mask,
                                                   uint32_t final_words[8]){
 uint32_t inner[8],outer[8],u[8],acc[8];
 #pragma unroll
 for(int j=0;j<8;j++){
  uint64_t x=prep[i].inner[j];inner[j]=hi?uint32_t(x>>32):uint32_t(x);
  x=prep[i].outer[j];outer[j]=hi?uint32_t(x>>32):uint32_t(x);
  x=prep[i].u1[j];u[j]=hi?uint32_t(x>>32):uint32_t(x);
  acc[j]=u[j];
 }
 // EXACTLY 2047 more iterations after the original U1 (total: 2048).
 // Each HMAC uses two independent WARP2 SHA512 compressions.
 #pragma unroll 1
 for(int iter=1;iter<2048;iter++){
  uint32_t s[8];
  #pragma unroll
  for(int j=0;j<8;j++)s[j]=inner[j];
  warp2_compress(s,u,hi,mask);
  uint32_t o[8];
  #pragma unroll
  for(int j=0;j<8;j++)o[j]=outer[j];
  warp2_compress(o,s,hi,mask);
  #pragma unroll
  for(int j=0;j<8;j++){
   u[j]=o[j];acc[j]^=o[j];
  }
 }
 #pragma unroll
 for(int j=0;j<8;j++)final_words[j]=acc[j];
}

__global__ void derive_finish_warp2_kernel(const V192Prepared* prep,uint8_t* seed_out,int n){
 const int tid=(int)(blockIdx.x*blockDim.x+threadIdx.x);
 const int i=tid>>1;
 if(i>=n)return; // Both lanes of any pair exit together.
 const bool hi=(tid&1)!=0;
 const unsigned mask=__activemask();
 uint32_t acc[8];v192_pbkdf2_lanes(prep,i,hi,mask,acc);
 uint32_t other[8];
 // All participating lanes must execute the shuffle before lane0 branches.
 #pragma unroll
 for(int j=0;j<8;j++)other[j]=__shfl_xor_sync(mask,acc[j],1);
 if(!hi){
  uint8_t bseed[64],priv[32];
  #pragma unroll
  for(int j=0;j<8;j++){
   uint64_t combined=((uint64_t)other[j]<<32)|acc[j];
   store64(bseed+8*j,combined);
  }
  slip10(bseed,priv);
  #pragma unroll
  for(int j=0;j<32;j++)seed_out[(size_t)i*32+j]=priv[j];
 }
}
