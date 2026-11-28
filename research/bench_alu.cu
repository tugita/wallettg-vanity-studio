// Raw INT32 ALU throughput: 16 independent chains of XOR/SHR/SHL/ADD,
// fully unrolled so static == dynamic instruction count.
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cuda_runtime.h>

__global__ void k_alu(uint32_t s,uint32_t* __restrict__ out){
 uint32_t v[16];
 #pragma unroll
 for(int j=0;j<16;j++)v[j]=s*2654435761u+j*0x9e3779b9u+1u;
 #pragma unroll
 for(int i=0;i<64;i++){
  #pragma unroll
  for(int j=0;j<16;j++){
   const uint32_t t=v[(j+1)&15];
   v[j]=(v[j]^(t>>7))+(t<<11);
  }
 }
 uint32_t r=0;
 #pragma unroll
 for(int j=0;j<16;j++)r^=v[j];
 out[blockIdx.x*blockDim.x+threadIdx.x]=r;
}

int main(int argc,char**argv){
 int block=128,blocks=3072;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--block")&&i+1<argc)block=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--blocks")&&i+1<argc)blocks=atoi(argv[++i]);
 }
 uint32_t* d=nullptr;cudaMalloc(&d,(size_t)blocks*block*4);
 cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);
 for(int pass=0;pass<2;pass++){ // warm pass then measured pass
  cudaEventRecord(a);
  for(int r=0;r<8;r++)k_alu<<<blocks,block>>>(0x12345678u+r,d);
  cudaEventRecord(b);cudaEventSynchronize(b);
  float ms=0;cudaEventElapsedTime(&ms,a,b);
  double thr=(double)blocks*block*8;
  if(pass)printf("[ALU] threads=%d instr_per_thread=4096 launches=8 ms=%.2f ops_per_s=%.3e\n",blocks*block,ms,thr*4096.0/(ms/1000.0));
 }
 cudaError_t e=cudaGetLastError();if(e!=cudaSuccess)printf("err %s\n",cudaGetErrorString(e));
 return 0;
}
