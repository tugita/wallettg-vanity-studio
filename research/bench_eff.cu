// Efficiency of PBKDF2 against the pure ALU-pipe ceiling, measured interleaved
// so both kernels see the same clock/temperature.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <algorithm>
#include <vector>
#include <cuda_runtime.h>
#include "../baseline/v20/sha512_pbkdf2.h"

// 16 chains x 64 steps x (1 SHF + 1 LOP3) = 2048 ALU-pipe ops per thread.
__global__ void k_alupipe(uint32_t s,uint32_t n,uint32_t* __restrict__ out){
 uint32_t v[16];
 #pragma unroll
 for(int j=0;j<16;j++)v[j]=s*2654435761u+j*0x9e3779b9u+1u;
 #pragma unroll
 for(int i=0;i<64;i++){
  #pragma unroll
  for(int j=0;j<16;j++){
   const uint32_t t=v[(j+1)&15];
   v[j]=__funnelshift_r(v[j],t,n)^0x9e3779b9u;
  }
 }
 uint32_t r=0;
 #pragma unroll
 for(int j=0;j<16;j++)r^=v[j];
 out[blockIdx.x*blockDim.x+threadIdx.x]=r;
}

__global__ void k_prod(const uint8_t* __restrict__ keys,int n,unsigned long long* __restrict__ out){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=n)return;
 uint8_t o[64];v20::pbkdf2_bip39(keys+(size_t)i*80,80,o);
 unsigned long long s=0;for(int j=0;j<64;j+=8){unsigned long long v=0;for(int k=0;k<8;k++)v=(v<<8)|o[j+k];s^=v;}
 out[i]=s;
}

static double med(std::vector<double> v){std::sort(v.begin(),v.end());return v[v.size()/2];}

int main(int argc,char**argv){
 int n=500000,block=128,pairs=12,aluThreads=2621440,aluBlock=128;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--n")&&i+1<argc)n=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--pairs")&&i+1<argc)pairs=atoi(argv[++i]);
 }
 uint8_t* host=(uint8_t*)malloc((size_t)n*80);
 for(int i=0;i<n;i++){unsigned x=(unsigned)i*2654435761u+1u;for(int j=0;j<80;j++){x=x*1664525u+1013904223u;host[(size_t)i*80+j]=(uint8_t)('a'+(x>>16)%26);}}
 uint8_t* dk=nullptr;cudaMalloc(&dk,(size_t)n*80);cudaMemcpy(dk,host,(size_t)n*80,cudaMemcpyHostToDevice);
 unsigned long long* dout=nullptr;cudaMalloc(&dout,(size_t)n*8);
 uint32_t* dalu=nullptr;cudaMalloc(&dalu,(size_t)aluThreads*4);

 auto t_alu=[&](){cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);cudaEventRecord(a);
   k_alupipe<<<aluThreads/aluBlock,aluBlock>>>(0x1234u,7u,dalu);cudaEventRecord(b);cudaEventSynchronize(b);
   float ms=0;cudaEventElapsedTime(&ms,a,b);cudaEventDestroy(a);cudaEventDestroy(b);return (double)ms;};
 auto t_pbk=[&](){cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);cudaEventRecord(a);
   k_prod<<<(n+block-1)/block,block>>>(dk,n,dout);cudaEventRecord(b);cudaEventSynchronize(b);
   float ms=0;cudaEventElapsedTime(&ms,a,b);cudaEventDestroy(a);cudaEventDestroy(b);return (double)ms;};

 t_alu();t_pbk(); // warm
 std::vector<double> ta,tp;
 for(int p=0;p<pairs;p++){
  if(p&1){tp.push_back(t_pbk());ta.push_back(t_alu());}
  else{ta.push_back(t_alu());tp.push_back(t_pbk());}
 }
 double alu_ops_per_s=(double)aluThreads*2048.0/(med(ta)/1000.0);
 double wps=(double)n/(med(tp)/1000.0);
 double pbk_alu_ops=wps*4096.0*2624.0;
 printf("[EFF] alu_pipe_peak = %.3e ops/s  (ms %.1f)\n",alu_ops_per_s,med(ta));
 printf("[EFF] pbkdf2        = %.0f wallets/s -> %.3e alu ops/s (ms %.1f)\n",wps,pbk_alu_ops,med(tp));
 printf("[EFF] PBKDF2 uses %.1f%% of the ALU pipe; headroom = %.2fx\n",
        100.0*pbk_alu_ops/alu_ops_per_s, alu_ops_per_s/pbk_alu_ops);
 return 0;
}
