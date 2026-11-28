// Isolated single-compression test: v22 vs v20 vs host reference.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cuda_runtime.h>
#include "sha512_v22.h"
#include "../baseline/v20/sha512_pbkdf2.h"

__global__ void k_both(const uint64_t* s8,const uint64_t* in8,uint64_t* out22,uint64_t* out20){
 uint64_t a[8],b[8],in[8];
 for(int i=0;i<8;i++){a[i]=s8[i];b[i]=s8[i];in[i]=in8[i];}
 v22::compress_fixed64(a,in);
 v20::compress64(b,in);
 for(int i=0;i<8;i++){out22[i]=a[i];out20[i]=b[i];}
}

int main(){
 uint64_t hs[8]={0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                 0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
 uint64_t in[8]={0x6162636465666768ULL,0x1112131415161718ULL,0x2122232425262728ULL,0x3132333435363738ULL,
                 0x4142434445464748ULL,0x5152535455565758ULL,0x6162636465666768ULL,0x7172737475767778ULL};
 uint64_t *ds,*di,*da,*db;cudaMalloc(&ds,64);cudaMalloc(&di,64);cudaMalloc(&da,64);cudaMalloc(&db,64);
 cudaMemcpy(ds,hs,64,cudaMemcpyHostToDevice);cudaMemcpy(di,in,64,cudaMemcpyHostToDevice);
 k_both<<<1,1>>>(ds,di,da,db);cudaDeviceSynchronize();
 uint64_t ra[8],rb[8];cudaMemcpy(ra,da,64,cudaMemcpyDeviceToHost);cudaMemcpy(rb,db,64,cudaMemcpyDeviceToHost);
 printf("v22:");for(int i=0;i<8;i++)printf(" %016llx",(unsigned long long)ra[i]);printf("\n");
 printf("v20:");for(int i=0;i<8;i++)printf(" %016llx",(unsigned long long)rb[i]);printf("\n");
 printf("in :");for(int i=0;i<8;i++)printf(" %016llx",(unsigned long long)in[i]);printf("\n");
 return 0;
}
