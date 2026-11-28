// A/B harness with interleaved launches so thermal drift affects both engines equally.
// Reports median and quartiles of per-launch throughput for each engine.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <algorithm>
#include <vector>
#include <cuda_runtime.h>
#include "../baseline/v20/sha512_pbkdf2.h"
#include "sha512_v22.h"

__device__ void pbkdf2_v22(const uint8_t* pw,int len,uint8_t out[64]){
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

__global__ void k_prod(const uint8_t* __restrict__ keys,int n,unsigned long long* __restrict__ out){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=n)return;
 uint8_t o[64];v20::pbkdf2_bip39(keys+(size_t)i*80,80,o);
 unsigned long long s=0;for(int j=0;j<64;j+=8){unsigned long long v=0;for(int k=0;k<8;k++)v=(v<<8)|o[j+k];s^=v;}
 out[i]=s;
}
__global__ void k_v22(const uint8_t* __restrict__ keys,int n,unsigned long long* __restrict__ out){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=n)return;
 uint8_t o[64];pbkdf2_v22(keys+(size_t)i*80,80,o);
 unsigned long long s=0;for(int j=0;j<64;j+=8){unsigned long long v=0;for(int k=0;k<8;k++)v=(v<<8)|o[j+k];s^=v;}
 out[i]=s;
}

static double timed(const uint8_t* dk,int n,int block,unsigned long long* dout,bool v22){
 cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);
 cudaEventRecord(a);
 if(v22)k_v22<<<(n+block-1)/block,block>>>(dk,n,dout);
 else k_prod<<<(n+block-1)/block,block>>>(dk,n,dout);
 cudaEventRecord(b);cudaEventSynchronize(b);
 float ms=0;cudaEventElapsedTime(&ms,a,b);
 cudaEventDestroy(a);cudaEventDestroy(b);
 return ms;
}

static double med(std::vector<double> v){std::sort(v.begin(),v.end());return v[v.size()/2];}

int main(int argc,char**argv){
 int n=500000,block=128,pairs=12;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--n")&&i+1<argc)n=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--block")&&i+1<argc)block=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--pairs")&&i+1<argc)pairs=atoi(argv[++i]);
 }
 uint8_t* host=(uint8_t*)malloc((size_t)n*80);
 for(int i=0;i<n;i++){
  unsigned x=(unsigned)i*2654435761u+12345u;
  for(int j=0;j<80;j++){x=x*1664525u+1013904223u;host[(size_t)i*80+j]=(uint8_t)('a'+(x>>16)%26);}
 }
 uint8_t* dk=nullptr;cudaMalloc(&dk,(size_t)n*80);cudaMemcpy(dk,host,(size_t)n*80,cudaMemcpyHostToDevice);
 unsigned long long* dout=nullptr;cudaMalloc(&dout,(size_t)n*8);
 // warm up both paths
 timed(dk,n,block,dout,false);timed(dk,n,block,dout,true);
 std::vector<double> t20,t22;
 for(int p=0;p<pairs;p++){
  const bool flip=(p&1);
  t20.push_back(timed(dk,n,block,dout,flip?true:false));
  t22.push_back(timed(dk,n,block,dout,flip?false:true));
 }
 auto wps=[&](double ms){return (double)n/(ms/1000.0);};
 printf("[AB] n=%d block=%d pairs=%d\n",n,block,pairs);
 printf("[AB] v20  median=%.0f wallets/s  (min %.0f max %.0f ms %.2f)\n",wps(med(t20)),wps(*std::max_element(t20.begin(),t20.end())),wps(*std::min_element(t20.begin(),t20.end())),med(t20));
 printf("[AB] v22  median=%.0f wallets/s  (min %.0f max %.0f ms %.2f)\n",wps(med(t22)),wps(*std::max_element(t22.begin(),t22.end())),wps(*std::min_element(t22.begin(),t22.end())),med(t22));
 printf("[AB] ratio v22/v20 = %.4f\n",med(t20)/med(t22));
 cudaError_t e=cudaGetLastError();if(e!=cudaSuccess)printf("err %s\n",cudaGetErrorString(e));
 return 0;
}
