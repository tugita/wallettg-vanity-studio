// PBKDF2-only microbenchmark: isolates the 2048-iteration BIP39 derivation.
// Measures wallets/s for the production engine and (later) experimental engines.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cuda_runtime.h>
#include "../baseline/v20/sha512_pbkdf2.h"

static void ck(cudaError_t e,const char* what){if(e!=cudaSuccess){fprintf(stderr,"CUDA %s: %s\n",what,cudaGetErrorString(e));exit(2);}}

// Production engine: exactly what v211_lop3_ch executes for PBKDF2.
__global__ void k_prod(const uint8_t* __restrict__ keys,int n,unsigned long long* __restrict__ out){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=n)return;
 uint8_t o[64];v20::pbkdf2_bip39(keys+(size_t)i*80,80,o);
 unsigned long long s=0;for(int j=0;j<64;j+=8){unsigned long long v=0;for(int k=0;k<8;k++)v=(v<<8)|o[j+k];s^=v;}
 out[i]=s;
}

static double bench(void(*launch)(int,int,const uint8_t*,unsigned long long*),int n,int block,int reps){
 dim3 grid((n+block-1)/block);
 cudaEvent_t a,b;ck(cudaEventCreate(&a),"ev");ck(cudaEventCreate(&b),"ev");
 launch(grid.x,block,nullptr,nullptr);
 ck(cudaDeviceSynchronize(),"warm");
 ck(cudaEventRecord(a),"rec");
 for(int r=0;r<reps;r++)launch(grid.x,block,nullptr,nullptr);
 ck(cudaEventRecord(b),"rec");ck(cudaEventSynchronize(b),"sync");
 float ms=0;ck(cudaEventElapsedTime(&ms,a,b),"elapsed");
 cudaEventDestroy(a);cudaEventDestroy(b);
 return ms;
}

static uint8_t* g_keys=nullptr;static unsigned long long* g_out=nullptr;

extern "C" void launch_prod(int gx,int bx,const uint8_t*,unsigned long long*){
 k_prod<<<gx,bx>>>(g_keys,gx*bx,g_out);
}

int main(int argc,char**argv){
 int n=2'000'000,block=128,reps=1;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--n")&&i+1<argc)n=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--block")&&i+1<argc)block=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--reps")&&i+1<argc)reps=atoi(argv[++i]);
 }
 cudaDeviceProp prop{};ck(cudaGetDeviceProperties(&prop,0),"prop");
 ck(cudaMalloc((void**)&g_keys,(size_t)n*80),"malloc");ck(cudaMalloc((void**)&g_out,(size_t)n*8),"malloc");
 uint8_t* host=(uint8_t*)malloc((size_t)n*80);
 for(int i=0;i<n;i++){
  unsigned x=(unsigned)i*2654435761u+12345u;
  for(int j=0;j<80;j++){x=x*1664525u+1013904223u;host[(size_t)i*80+j]=(uint8_t)('a'+(x>>16)%26);}
 }
 ck(cudaMemcpy(g_keys,host,(size_t)n*80,cudaMemcpyHostToDevice),"copy");
 double ms=bench(launch_prod,n,block,reps);
 double wps=(double)n*reps/(ms/1000.0);
 printf("[BENCH] engine=production wallets=%d reps=%d block=%d ms=%.2f wallets_per_s=%.1f compressions_per_s=%.0f\n",
        n,reps,block,ms,wps,wps*4096.0);
 printf("[BENCH] sms=%d\n",prop.multiProcessorCount);
 return 0;
}
