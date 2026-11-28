#pragma once
// Two cooperating CUDA lanes per SHA512 digest (low32/high32).
// Derived from V19.1 WARP2 micro; full 80-round SHA512 compression.
// IMPORTANT: callers must ensure BOTH lanes of the pair participate in every shuffle.
#if !defined(__CUDACC__)
#error This header is CUDA-only
#endif
__device__ __forceinline__ uint32_t p_add(uint32_t a,uint32_t b,bool hi,unsigned active){
 const uint32_t sum=a+b;
 const uint32_t carry=(sum<a);
 const uint32_t other_carry=__shfl_xor_sync(active,carry,1);
 return hi?(sum+other_carry):sum;
}
__device__ __forceinline__ uint32_t p_rotr(uint32_t own,unsigned n,unsigned active){
 if(!n)return own;
 uint32_t other=__shfl_xor_sync(active,own,1);
 if(n==32)return other;
 if(n>32){uint32_t tmp=own;own=other;other=tmp;n-=32;}
 return (own>>n)|(other<<(32-n));
}
__device__ __forceinline__ uint32_t p_shr(uint32_t own,unsigned n,bool hi,unsigned active){
 if(!n)return own;
 if(n>=64)return 0;
 if(n<32){
  uint32_t other=__shfl_xor_sync(active,own,1);
  return hi?(own>>n):((own>>n)|(other<<(32-n)));
 }
 if(hi)return 0;
 uint32_t other=__shfl_xor_sync(active,own,1);
 return other>>(n-32);
}
__device__ __forceinline__ uint32_t p_s0(uint32_t x,bool hi,unsigned mask){return p_rotr(x,1,mask)^p_rotr(x,8,mask)^p_shr(x,7,hi,mask);}
__device__ __forceinline__ uint32_t p_s1(uint32_t x,bool hi,unsigned mask){return p_rotr(x,19,mask)^p_rotr(x,61,mask)^p_shr(x,6,hi,mask);}
__device__ __forceinline__ uint32_t p_S0(uint32_t x,unsigned mask){return p_rotr(x,28,mask)^p_rotr(x,34,mask)^p_rotr(x,39,mask);}
__device__ __forceinline__ uint32_t p_S1(uint32_t x,unsigned mask){return p_rotr(x,14,mask)^p_rotr(x,18,mask)^p_rotr(x,41,mask);}

__device__ __forceinline__ void warp2_compress(uint32_t s[8],const uint32_t in[8],bool hi,unsigned mask){
 uint32_t w[16];
#pragma unroll
 for(int i=0;i<8;i++)w[i]=in[i];
 w[8]=hi?0x80000000U:0U;
#pragma unroll
 for(int i=9;i<15;i++)w[i]=0;
 w[15]=hi?0U:1536U;
 uint32_t a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
 for(int t=0;t<80;t++){
  uint32_t wt;
  if(t<16)wt=w[t];
  else{
   const int i=t&15;
   wt=p_add(p_add(p_add(w[i],p_s0(w[(t-15)&15],hi,mask),hi,mask),w[(t-7)&15],hi,mask),p_s1(w[(t-2)&15],hi,mask),hi,mask);
   w[i]=wt;
  }
  const uint64_t k=SHA512K[t];
  const uint32_t kt=hi?static_cast<uint32_t>(k>>32):static_cast<uint32_t>(k);
  uint32_t t1=p_add(p_add(p_add(p_add(h,p_S1(e,mask),hi,mask),((e&f)^(~e&g)),hi,mask),kt,hi,mask),wt,hi,mask);
  uint32_t t2=p_add(p_S0(a,mask),((a&b)^(a&c)^(b&c)),hi,mask);
  h=g;g=f;f=e;e=p_add(d,t1,hi,mask);d=c;c=b;b=a;a=p_add(t1,t2,hi,mask);
 }
 s[0]=p_add(s[0],a,hi,mask);s[1]=p_add(s[1],b,hi,mask);
 s[2]=p_add(s[2],c,hi,mask);s[3]=p_add(s[3],d,hi,mask);
 s[4]=p_add(s[4],e,hi,mask);s[5]=p_add(s[5],f,hi,mask);
 s[6]=p_add(s[6],g,hi,mask);s[7]=p_add(s[7],h,hi,mask);
}

