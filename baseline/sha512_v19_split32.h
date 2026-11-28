#pragma once
// V19 research: SHA512 full 80-round compression with explicit 32-bit limbs.
// For 64-byte HMAC continuation message, original data[0..7] is big endian SHA words.
// No change to PBKDF2 iterations, semantics or SHA constants.
struct V19Word {uint32_t lo,hi;};
HD DI V19Word v19_from64(uint64_t x){V19Word z={(uint32_t)x,(uint32_t)(x>>32)};return z;}
HD DI uint64_t v19_to64(V19Word x){return ((uint64_t)x.hi<<32)|x.lo;}
HD DI V19Word v19_add(V19Word a,V19Word b){
 V19Word o;
#if defined(V191_PTX_CARRY) && defined(__CUDA_ARCH__)
 // Keep add.cc and addc adjacent within ONE asm block: CC.CF is implicit.
 asm volatile("{\n\t"
              "add.cc.u32 %0, %2, %3;\n\t"
              "addc.u32 %1, %4, %5;\n\t"
              "}"
              : "=r"(o.lo), "=r"(o.hi)
              : "r"(a.lo), "r"(b.lo), "r"(a.hi), "r"(b.hi));
#else
 o.lo=a.lo+b.lo;
 o.hi=a.hi+b.hi+(uint32_t)(o.lo<a.lo);
#endif
 return o;
}
HD DI V19Word v19_xor(V19Word a,V19Word b){return {a.lo^b.lo,a.hi^b.hi};}
HD DI V19Word v19_and(V19Word a,V19Word b){return {a.lo&b.lo,a.hi&b.hi};}
HD DI V19Word v19_not(V19Word a){return {~a.lo,~a.hi};}
HD DI V19Word v19_rotr(V19Word x,int n){
 n &= 63;
 if(!n)return x;
 if(n==32)return {x.hi,x.lo};
 // For n>32 first swap halves; PTX shf.r computes low 32 bits of [b:a] >> n.
 if(n>32){uint32_t temp=x.lo;x.lo=x.hi;x.hi=temp;n-=32;}
 V19Word o;
#if defined(V191_PTX_SHF) && defined(__CUDA_ARCH__)
 asm volatile("shf.r.wrap.b32 %0, %1, %2, %3;"
              : "=r"(o.lo): "r"(x.lo),"r"(x.hi),"r"((uint32_t)n));
 asm volatile("shf.r.wrap.b32 %0, %1, %2, %3;"
              : "=r"(o.hi): "r"(x.hi),"r"(x.lo),"r"((uint32_t)n));
#else
 o.lo=(x.lo>>n)|(x.hi<<(32-n));
 o.hi=(x.hi>>n)|(x.lo<<(32-n));
#endif
 return o;
}
HD DI V19Word v19_shr(V19Word x,int n){
 if(!n)return x;
 if(n<32)return {(x.lo>>n)|(x.hi<<(32-n)),x.hi>>n};
 if(n==32)return {x.hi,0};
 if(n<64)return {x.hi>>(n-32),0};
 return {0,0};
}
HD DI V19Word v19_ch(V19Word a,V19Word b,V19Word c){return v19_xor(c,v19_and(a,v19_xor(b,c)));}
HD DI V19Word v19_maj(V19Word a,V19Word b,V19Word c){return v19_xor(v19_and(a,b),v19_and(v19_xor(a,b),c));}
HD DI V19Word v19_s0(V19Word x){return v19_xor(v19_xor(v19_rotr(x,1),v19_rotr(x,8)),v19_shr(x,7));}
HD DI V19Word v19_s1(V19Word x){return v19_xor(v19_xor(v19_rotr(x,19),v19_rotr(x,61)),v19_shr(x,6));}
HD DI V19Word v19_S0(V19Word x){return v19_xor(v19_xor(v19_rotr(x,28),v19_rotr(x,34)),v19_rotr(x,39));}
HD DI V19Word v19_S1(V19Word x){return v19_xor(v19_xor(v19_rotr(x,14),v19_rotr(x,18)),v19_rotr(x,41));}
HD DI void compress512_v19_split32(uint64_t *state,const uint64_t data[8]){
 V19Word w[16];
 for(int i=0;i<8;i++)w[i]=v19_from64(data[i]);
 w[8]=v19_from64(0x8000000000000000ULL);
 for(int i=9;i<15;i++)w[i]={0,0};
 w[15]=v19_from64(1536ULL);
 V19Word a=v19_from64(state[0]),b=v19_from64(state[1]),c=v19_from64(state[2]),d=v19_from64(state[3]);
 V19Word e=v19_from64(state[4]),f=v19_from64(state[5]),g=v19_from64(state[6]),hh=v19_from64(state[7]);
#if defined(V191_UNROLL16) && defined(__CUDA_ARCH__)
#pragma unroll 16
#endif
 for(int t=0;t<80;t++){
  V19Word wt;
  if(t<16)wt=w[t];
  else {
   const int idx=t&15;
   wt=v19_add(v19_add(v19_add(w[idx],v19_s0(w[(t-15)&15])),w[(t-7)&15]),v19_s1(w[(t-2)&15]));
   w[idx]=wt;
  }
  V19Word t1=v19_add(v19_add(v19_add(v19_add(hh,v19_S1(e)),v19_ch(e,f,g)),v19_from64(SHA512K[t])),wt);
  V19Word t2=v19_add(v19_S0(a),v19_maj(a,b,c));
  hh=g;g=f;f=e;e=v19_add(d,t1);d=c;c=b;b=a;a=v19_add(t1,t2);
 }
 state[0]+=v19_to64(a);state[1]+=v19_to64(b);state[2]+=v19_to64(c);state[3]+=v19_to64(d);
 state[4]+=v19_to64(e);state[5]+=v19_to64(f);state[6]+=v19_to64(g);state[7]+=v19_to64(hh);
}
