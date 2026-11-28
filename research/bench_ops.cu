// Per-pipe INT throughput: SHF (funnel), LOP3, IADD3 measured separately.
// Each kernel: 16 independent chains x 64 unrolled steps of pure ops.
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cuda_runtime.h>

#define CHAINS 16
#define STEPS 64

__global__ void k_shf(uint32_t s,uint32_t* __restrict__ out,uint32_t n){
 uint32_t v[CHAINS];
 #pragma unroll
 for(int j=0;j<CHAINS;j++)v[j]=s*2654435761u+j*0x9e3779b9u+1u;
 #pragma unroll
 for(int i=0;i<STEPS;i++){
  #pragma unroll
  for(int j=0;j<CHAINS;j++){
   const uint32_t t=v[(j+1)&15];
   v[j]=__funnelshift_r(v[j],t,n);   // one SHF per element
  }
 }
 uint32_t r=0;
 #pragma unroll
 for(int j=0;j<CHAINS;j++)r^=v[j];
 out[blockIdx.x*blockDim.x+threadIdx.x]=r;
}

__global__ void k_lop3(uint32_t s,uint32_t* __restrict__ out){
 uint32_t v[CHAINS];
 #pragma unroll
 for(int j=0;j<CHAINS;j++)v[j]=s*2654435761u+j*0x9e3779b9u+1u;
 #pragma unroll
 for(int i=0;i<STEPS;i++){
  #pragma unroll
  for(int j=0;j<CHAINS;j++){
   const uint32_t t=v[(j+1)&15];
   v[j]=v[j]^t^0x9e3779b9u;          // one 3-input LOP3 per element
  }
 }
 uint32_t r=0;
 #pragma unroll
 for(int j=0;j<CHAINS;j++)r^=v[j];
 out[blockIdx.x*blockDim.x+threadIdx.x]=r;
}

__global__ void k_iadd(uint32_t s,uint32_t* __restrict__ out){
 uint32_t v[CHAINS];
 #pragma unroll
 for(int j=0;j<CHAINS;j++)v[j]=s*2654435761u+j*0x9e3779b9u+1u;
 #pragma unroll
 for(int i=0;i<STEPS;i++){
  #pragma unroll
  for(int j=0;j<CHAINS;j++){
   const uint32_t t=v[(j+1)&15];
   v[j]=v[j]+t;                       // one IADD3 per element
  }
 }
 uint32_t r=0;
 #pragma unroll
 for(int j=0;j<CHAINS;j++)r^=v[j];
 out[blockIdx.x*blockDim.x+threadIdx.x]=r;
}

template<typename F>
static void run(const char* name,F f,int blocks,int block,int launches,uint32_t* d){
 cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);
 double best=1e30;
 for(int pass=0;pass<2;pass++){
  cudaEventRecord(a);
  for(int r=0;r<launches;r++)f(blocks,block,d,r);
  cudaEventRecord(b);cudaEventSynchronize(b);
  float ms=0;cudaEventElapsedTime(&ms,a,b);
  if(pass&&ms<best)best=ms;
 }
 printf("[OPS] %-6s ms=%.2f\n",name,best);
}

int main(int argc,char**argv){
 int block=128,blocks=3072;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--block")&&i+1<argc)block=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--blocks")&&i+1<argc)blocks=atoi(argv[++i]);
 }
 uint32_t* d=nullptr;cudaMalloc(&d,(size_t)blocks*block*4);
 const int launches=8;
 run("shf",[&](int g,int b,uint32_t* p,int r){k_shf<<<g,b>>>(0x1234u+r,p,7u);},blocks,block,launches,d);
 run("lop3",[&](int g,int b,uint32_t* p,int r){k_lop3<<<g,b>>>(0x1234u+r,p);},blocks,block,launches,d);
 run("iadd",[&](int g,int b,uint32_t* p,int r){k_iadd<<<g,b>>>(0x1234u+r,p);},blocks,block,launches,d);
 printf("threads_per_launch=%d launches=%d\n",blocks*block,launches);
 return 0;
}
