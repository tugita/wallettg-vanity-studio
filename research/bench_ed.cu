// Ed25519 single-scalar-multiplication microbenchmark (one wallet per thread).
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <algorithm>
#include <cuda_runtime.h>
#include "../baseline/ed25519_core.h"

__global__ void k_ed(const uint8_t* __restrict__ seeds,uint8_t* __restrict__ pubs,int n){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 uint8_t pub[32];ed25519_pub(seeds+(size_t)i*32,pub);
 for(int j=0;j<32;j++)pubs[(size_t)i*32+j]=pub[j];
}

static double timed(const uint8_t* ds,uint8_t* dp,int n,int block){
 cudaEvent_t a,b;cudaEventCreate(&a);cudaEventCreate(&b);
 cudaEventRecord(a);
 k_ed<<<(n+block-1)/block,block>>>(ds,dp,n);
 cudaEventRecord(b);cudaEventSynchronize(b);
 float ms=0;cudaEventElapsedTime(&ms,a,b);
 cudaEventDestroy(a);cudaEventDestroy(b);
 return ms;
}
static double med(std::vector<double> v){std::sort(v.begin(),v.end());return v[v.size()/2];}

int main(int argc,char**argv){
 int n=2000000,block=128;bool kat=false;const char* out=nullptr;
 for(int i=1;i<argc;i++){
  if(!strcmp(argv[i],"--n")&&i+1<argc)n=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--block")&&i+1<argc)block=atoi(argv[++i]);
  else if(!strcmp(argv[i],"--kat")&&i+1<argc){kat=true;out=argv[++i];}
 }
 std::vector<uint8_t> seeds((size_t)n*32);
 for(int i=0;i<n;i++){unsigned x=(unsigned)i*2654435761u+7u;for(int j=0;j<32;j++){x=x*1664525u+1013904223u;seeds[(size_t)i*32+j]=(uint8_t)(x>>16);}}
 uint8_t *ds=nullptr,*dp=nullptr;
 cudaMalloc(&ds,(size_t)n*32);cudaMalloc(&dp,(size_t)n*32);
 cudaMemcpy(ds,seeds.data(),(size_t)n*32,cudaMemcpyHostToDevice);
 if(kat){
  k_ed<<<(n+block-1)/block,block>>>(ds,dp,n);
  cudaError_t e=cudaDeviceSynchronize();if(e!=cudaSuccess){printf("cuda %s\n",cudaGetErrorString(e));return 2;}
  std::vector<uint8_t> r((size_t)n*32);cudaMemcpy(r.data(),dp,(size_t)n*32,cudaMemcpyDeviceToHost);
  FILE* f=fopen(out,"wb");
  for(int i=0;i<n;i++){
   fprintf(f,"%s ", "");for(int j=0;j<32;j++)fprintf(f,"%02x",seeds[(size_t)i*32+j]);
   fprintf(f," ");for(int j=0;j<32;j++)fprintf(f,"%02x",r[(size_t)i*32+j]);fprintf(f,"\n");
  }
  fclose(f);printf("KAT written %s (%d)\n",out,n);return 0;
 }
 timed(ds,dp,n,block); // warm
 std::vector<double> t;
 for(int p=0;p<9;p++)t.push_back(timed(ds,dp,n,block));
 double m=med(t);
 printf("[ED] n=%d block=%d median_ms=%.2f wallets_per_s=%.0f\n",n,block,m,(double)n/(m/1000.0));
 cudaError_t e=cudaGetLastError();if(e!=cudaSuccess)printf("err %s\n",cudaGetErrorString(e));
 return 0;
}
