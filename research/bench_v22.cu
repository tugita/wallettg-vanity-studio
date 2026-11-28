// Compare the production PBKDF2 engine (v20) with the generated V22 engine,
// and verify V22 bit-exactly against hashlib.pbkdf2_hmac on the host.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cuda_runtime.h>
#include "../baseline/v20/sha512_pbkdf2.h"
#include "sha512_v22.h"



// V22: 2048 HMAC iterations, generic compression used only for the two key-setup
// blocks and the 140-byte salt block of U1 (two compressions per wallet at most).
__device__ void pbkdf2_v22(const uint8_t* pw,int len,uint8_t out[64]){
 v20::Hmac ctx;v20::init(ctx,pw,len);
 uint64_t salt[16];salt[0]=0x6d6e656d6f6e6963ULL;salt[1]=0x0000000180000000ULL;
 for(int i=2;i<15;i++)salt[i]=0ULL;salt[15]=1120ULL;
 uint64_t hi[8];for(int i=0;i<8;i++)hi[i]=ctx.inner[i];
 v20::compress_block(hi,salt);
 uint64_t u[8],acc[8];
 for(int i=0;i<8;i++)u[i]=ctx.outer[i];
 v22::compress_fixed64(u,hi);
 for(int i=0;i<8;i++)acc[i]=u[i];
 for(int it=1;it<2048;it++){
  for(int i=0;i<8;i++)hi[i]=ctx.inner[i];
  v22::compress_fixed64(hi,u);
  for(int i=0;i<8;i++)u[i]=ctx.outer[i];
  v22::compress_fixed64(u,hi);
  for(int i=0;i<8;i++)acc[i]^=u[i];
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
__global__ void k_kat(const uint8_t* __restrict__ keys,int n,uint8_t* __restrict__ out){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=n)return;
 pbkdf2_v22(keys+(size_t)i*80,80,out+(size_t)i*64);
}

int main(int argc,char**argv){
 int n=2'000'000,block=128,reps=1;const char* engine="v22";bool kat=false;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--n")&&i+1<argc)n=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--block")&&i+1<argc)block=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--reps")&&i+1<argc)reps=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--engine")&&i+1<argc)engine=argv[++i];
  else if(!strcmp(argv[i],"--kat"))kat=true;
 }
 uint8_t* host=(uint8_t*)malloc((size_t)n*80);
 for(int i=0;i<n;i++){
  unsigned x=(unsigned)i*2654435761u+12345u;
  for(int j=0;j<80;j++){x=x*1664525u+1013904223u;host[(size_t)i*80+j]=(uint8_t)('a'+(x>>16)%26);}
 }
 uint8_t* dk=nullptr;cudaMalloc(&dk,(size_t)n*80);cudaMemcpy(dk,host,(size_t)n*80,cudaMemcpyHostToDevice);
 if(kat){
  uint8_t* do_=nullptr;cudaMalloc(&do_,(size_t)n*64);
  k_kat<<<(n+block-1)/block,block>>>(dk,n,do_);
  cudaError_t e=cudaDeviceSynchronize();if(e!=cudaSuccess){printf("KAT cuda %s\n",cudaGetErrorString(e));return 2;}
  uint8_t* r=(uint8_t*)malloc((size_t)n*64);cudaMemcpy(r,do_,(size_t)n*64,cudaMemcpyDeviceToHost);
  FILE* f=fopen("kat_v22.txt","wb");
  for(int i=0;i<n;i++){char _tmp[81];memcpy(_tmp,host+(size_t)i*80,80);_tmp[80]=0;fprintf(f,"%s ",_tmp);fprintf(f,"%s\n",[&]{static char hx[129];for(int j=0;j<64;j++)sprintf(hx+2*j,"%02x",r[(size_t)i*64+j]);return hx;}());}
  fclose(f);printf("KAT written: kat_v22.txt (%d vectors)\n",n);return 0;
 }
 unsigned long long* dout=nullptr;cudaMalloc(&dout,(size_t)n*8);
 cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);
 double best=1e30, worst=0;
 for(int pass=0;pass<3;pass++){
  cudaEventRecord(a);
  for(int r=0;r<reps;r++){
   if(!strcmp(engine,"v22"))k_v22<<<(n+block-1)/block,block>>>(dk,n,dout);
   else k_prod<<<(n+block-1)/block,block>>>(dk,n,dout);
  }
  cudaEventRecord(b);cudaEventSynchronize(b);
  float ms=0;cudaEventElapsedTime(&ms,a,b);
  if(pass){ if(ms<best)best=ms; if(ms>worst)worst=ms; }
 }
 double wps=(double)n*reps/(best/1000.0);
 printf("[BENCH] engine=%s wallets=%d reps=%d block=%d ms=%.2f wallets_per_s=%.0f (spread %.1f%%)\n",
        engine,n,reps,block,best,wps,(worst-best)/best*100.0);
 cudaError_t e=cudaGetLastError();if(e!=cudaSuccess)printf("err %s\n",cudaGetErrorString(e));
 return 0;
}


