// Direct A/B of the production engine and the V22 engine on one password.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cuda_runtime.h>
#include "../baseline/v20/sha512_pbkdf2.h"
#include "sha512_v22.h"

// Same wiring as bench_v22.cu but with intermediate dumps.
__device__ void pbkdf2_v22_dbg(const uint8_t* pw,int len,uint8_t out[64],uint64_t* u1,uint64_t* u2){
 v20::Hmac ctx;v20::init(ctx,pw,len);
 uint64_t salt[16];salt[0]=0x6d6e656d6f6e6963ULL;salt[1]=0x0000000180000000ULL;
 for(int i=2;i<15;i++)salt[i]=0ULL;salt[15]=1120ULL;
 uint64_t hi[8];for(int i=0;i<8;i++)hi[i]=ctx.inner[i];
 v20::compress_block(hi,salt);
 uint64_t u[8],acc[8];
 for(int i=0;i<8;i++)u[i]=ctx.outer[i];
 v22::compress_fixed64(u,hi);
 for(int i=0;i<8;i++){acc[i]=u[i];u1[i]=u[i];}
 for(int it=1;it<2048;it++){
  for(int i=0;i<8;i++)hi[i]=ctx.inner[i];
  v22::compress_fixed64(hi,u);
  for(int i=0;i<8;i++)u[i]=ctx.outer[i];
  v22::compress_fixed64(u,hi);
  if(it==1)for(int i=0;i<8;i++)u2[i]=u[i];
  for(int i=0;i<8;i++)acc[i]^=u[i];
 }
 for(int i=0;i<8;i++)v20::store(out+8*i,acc[i]);
}

// Reference wiring written independently: inner and outer through v22 only.
__device__ void pbkdf2_v22_b(const uint8_t* pw,int len,uint8_t out[64]){
 v20::Hmac ctx;v20::init(ctx,pw,len);
 uint64_t salt[16];salt[0]=0x6d6e656d6f6e6963ULL;salt[1]=0x0000000180000000ULL;
 for(int i=2;i<15;i++)salt[i]=0ULL;salt[15]=1120ULL;
 uint64_t inner[8];for(int i=0;i<8;i++)inner[i]=ctx.inner[i];
 v20::compress_block(inner,salt);
 uint64_t prev[8];
 for(int i=0;i<8;i++)prev[i]=ctx.outer[i];
 v22::compress_fixed64(prev,inner);
 uint64_t acc[8];for(int i=0;i<8;i++)acc[i]=prev[i];
 for(int it=1;it<2048;it++){
  uint64_t mid[8];for(int i=0;i<8;i++)mid[i]=ctx.inner[i];
  v22::compress_fixed64(mid,prev);
  for(int i=0;i<8;i++)prev[i]=ctx.outer[i];
  v22::compress_fixed64(prev,mid);
  for(int i=0;i<8;i++)acc[i]^=prev[i];
 }
 for(int i=0;i<8;i++)v20::store(out+8*i,acc[i]);
}

__global__ void k_cmp(const uint8_t* pw,int len,uint8_t* o20,uint8_t* o22,uint8_t* o22b,
                      uint64_t* a1,uint64_t* a2,uint64_t* b1,uint64_t* b2){
 v20::pbkdf2_bip39(pw,len,o20);
 pbkdf2_v22_dbg(pw,len,o22,a1,a2);
 pbkdf2_v22_b(pw,len,o22b);
 // reference intermediates from the production engine
 v20::Hmac ctx;v20::init(ctx,pw,len);
 uint64_t salt[16];salt[0]=0x6d6e656d6f6e6963ULL;salt[1]=0x0000000180000000ULL;
 for(int i=2;i<15;i++)salt[i]=0ULL;salt[15]=1120ULL;
 uint64_t h[8];for(int i=0;i<8;i++)h[i]=ctx.inner[i];
 v20::compress_block(h,salt);
 uint64_t u[8];for(int i=0;i<8;i++)u[i]=ctx.outer[i];
 v20::compress64(u,h);
 for(int i=0;i<8;i++)b1[i]=u[i];
 v20::hmac_u64(ctx,u,u);
 for(int i=0;i<8;i++)b2[i]=u[i];
}

static void hex(const char* tag,const uint8_t* p,int n){printf("%s: ",tag);for(int i=0;i<n;i++)printf("%02x",p[i]);printf("\n");}
static void hexw(const char* tag,const uint64_t* p){printf("%s:",tag);for(int i=0;i<8;i++)printf(" %016llx",(unsigned long long)p[i]);printf("\n");}

int main(){
 uint8_t pw[80];for(int i=0;i<80;i++)pw[i]=(uint8_t)('a'+i%26);
 uint8_t *dpw,*o20,*o22,*o22b;uint64_t *a1,*a2,*b1,*b2;
 cudaMalloc(&dpw,80);cudaMalloc(&o20,64);cudaMalloc(&o22,64);cudaMalloc(&o22b,64);
 cudaMalloc(&a1,64);cudaMalloc(&a2,64);cudaMalloc(&b1,64);cudaMalloc(&b2,64);
 cudaMemcpy(dpw,pw,80,cudaMemcpyHostToDevice);
 k_cmp<<<1,1>>>(dpw,80,o20,o22,o22b,a1,a2,b1,b2);
 cudaError_t e=cudaDeviceSynchronize();if(e!=cudaSuccess){printf("cuda %s\n",cudaGetErrorString(e));return 2;}
 uint8_t h20[64],h22[64],h22b[64];uint64_t A1[8],A2[8],B1[8],B2[8];
 cudaMemcpy(h20,o20,64,cudaMemcpyDeviceToHost);cudaMemcpy(h22,o22,64,cudaMemcpyDeviceToHost);
 cudaMemcpy(h22b,o22b,64,cudaMemcpyDeviceToHost);
 cudaMemcpy(A1,a1,64,cudaMemcpyDeviceToHost);cudaMemcpy(A2,a2,64,cudaMemcpyDeviceToHost);
 cudaMemcpy(B1,b1,64,cudaMemcpyDeviceToHost);cudaMemcpy(B2,b2,64,cudaMemcpyDeviceToHost);
 hex("prod ",h20,64);hex("v22  ",h22,64);hex("v22b ",h22b,64);
 hexw("U1-v22",A1);hexw("U1-prod",B1);
 hexw("U2-v22",A2);hexw("U2-prod",B2);
 printf("equal prod==v22: %d   prod==v22b: %d\n",memcmp(h20,h22,64)==0,memcmp(h20,h22b,64)==0);
 return 0;
}
