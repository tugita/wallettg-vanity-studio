#pragma once
#include "crypto_core.h"
// Portable Ed25519 group arithmetic based on the public-domain TweetNaCl formulas.
// Correctness must be tested against independent vectors on the target GPU before any search.
typedef int64_t gf[16];
HD DI void gf_copy(gf a,const gf b){for(int i=0;i<16;i++)a[i]=b[i];}
HD DI void gf_zero(gf a){for(int i=0;i<16;i++)a[i]=0;}
HD DI void gf_one(gf a){gf_zero(a);a[0]=1;}
HD DI void gf_car(gf a){for(int i=0;i<16;i++){a[i]+=(int64_t)1<<16;int64_t c=a[i]>>16;a[(i+1)%16]+=c-1+(i==15?37*(c-1):0);a[i]-=c<<16;}}
HD DI void gf_sel(gf a,gf b,int flag){int64_t c=~((int64_t)flag-1);for(int i=0;i<16;i++){int64_t t=c&(a[i]^b[i]);a[i]^=t;b[i]^=t;}}
HD DI void gf_add(gf o,const gf a,const gf b){for(int i=0;i<16;i++)o[i]=a[i]+b[i];}
HD DI void gf_sub(gf o,const gf a,const gf b){for(int i=0;i<16;i++)o[i]=a[i]-b[i];}
// V11 research: 16x16 signed-limb polynomial convolution. The reference
// 256-product schoolbook method remains the default / fallback.
HD DI void gf_mul_schoolbook(gf o,const gf a,const gf b){
 int64_t t[31];for(int i=0;i<31;i++)t[i]=0;
 for(int i=0;i<16;i++)for(int j=0;j<16;j++)t[i+j]+=a[i]*b[j];
 for(int i=0;i<15;i++)t[i]+=38*t[i+16];
 for(int i=0;i<16;i++)o[i]=t[i];gf_car(o);gf_car(o);
}
#ifdef V11_GF_KARATSUBA
// Two Karatsuba levels reduce the number of scalar integer multiplications
// from 256 to 144. Tests must establish whether additions/temporary storage
// erase the gain on GPU. No secret-dependent branches or memory addresses.
template<int N> HD DI void gf_polymul_karatsuba(const int64_t*a,const int64_t*b,int64_t*out){
 if constexpr (N<=4){
  for(int i=0;i<2*N-1;i++)out[i]=0;
  for(int i=0;i<N;i++)for(int j=0;j<N;j++)out[i+j]+=a[i]*b[j];
 }else{
  constexpr int H=N/2;
  int64_t low[N-1],high[N-1],cross[N-1],sa[H],sb[H];
  for(int i=0;i<H;i++){sa[i]=a[i]+a[i+H];sb[i]=b[i]+b[i+H];}
  gf_polymul_karatsuba<H>(a,b,low);
  gf_polymul_karatsuba<H>(a+H,b+H,high);
  gf_polymul_karatsuba<H>(sa,sb,cross);
  for(int i=0;i<2*N-1;i++)out[i]=0;
  for(int i=0;i<N-1;i++){
   out[i]+=low[i];
   out[i+N]+=high[i];
   out[i+H]+=cross[i]-low[i]-high[i];
  }
 }
}
#endif
HD DI void gf_mul(gf o,const gf a,const gf b){
#ifdef V11_GF_KARATSUBA
 int64_t t[31];gf_polymul_karatsuba<16>(a,b,t);
 for(int i=0;i<15;i++)t[i]+=38*t[i+16];
 for(int i=0;i<16;i++)o[i]=t[i];gf_car(o);gf_car(o);
#else
 gf_mul_schoolbook(o,a,b);
#endif
}
// Squaring has only 136 distinct products, not the 256 products of gf_mul.
// Work in a 31-limb temporary so aliasing (gf_sq(x,x)) remains correct.
HD DI void gf_sq(gf o,const gf a){
#ifdef V4_BASELINE_SQ
 gf_mul(o,a,a);
#else
 int64_t t[31];for(int i=0;i<31;i++)t[i]=0;
 for(int i=0;i<16;i++){
   t[i+i]+=a[i]*a[i];
   for(int j=i+1;j<16;j++)t[i+j]+=2*a[i]*a[j];
 }
 for(int i=0;i<15;i++)t[i]+=38*t[i+16];
 for(int i=0;i<16;i++)o[i]=t[i];
 gf_car(o);gf_car(o);
#endif
}
// Inverse modulo 2^255-19 via a fixed addition chain for z^(2^255-21).
// Roughly 254 field squarings + 11 field multiplications (versus ~252 multiplies
// in the reference square-and-multiply loop). No secret-dependent branching.
HD DI void gf_inv(gf out,const gf a){
#ifdef V6_BASELINE_INVERT
 gf c;gf_copy(c,a);for(int i=253;i>=0;i--){gf_sq(c,c);if(i!=2 && i!=4)gf_mul(c,c,a);}gf_copy(out,c);
#else
 gf t0,t1,t2,a11;
 gf_sq(t0,a); gf_sq(t1,t0); gf_sq(t1,t1); gf_mul(t1,a,t1);
 gf_mul(t0,t0,t1); gf_copy(a11,t0); // a^11
 gf_sq(t0,t0); gf_mul(t0,t1,t0); // a^(2^5-1)
 gf_sq(t1,t0);for(int i=1;i<5;i++)gf_sq(t1,t1);gf_mul(t0,t1,t0); // 2^10-1
 gf_sq(t1,t0);for(int i=1;i<10;i++)gf_sq(t1,t1);gf_mul(t1,t1,t0); // 2^20-1
 gf_sq(t2,t1);for(int i=1;i<20;i++)gf_sq(t2,t2);gf_mul(t1,t2,t1); // 2^40-1
 gf_sq(t1,t1);for(int i=1;i<10;i++)gf_sq(t1,t1);gf_mul(t0,t1,t0); // 2^50-1
 gf_sq(t1,t0);for(int i=1;i<50;i++)gf_sq(t1,t1);gf_mul(t1,t1,t0); // 2^100-1
 gf_sq(t2,t1);for(int i=1;i<100;i++)gf_sq(t2,t2);gf_mul(t1,t2,t1); // 2^200-1
 gf_sq(t1,t1);for(int i=1;i<50;i++)gf_sq(t1,t1);gf_mul(t0,t1,t0); // 2^250-1
 for(int i=0;i<5;i++)gf_sq(t0,t0);gf_mul(out,t0,a11); // 2^255-21
#endif
}
HD DI void gf_pack(uint8_t out[32],const gf n){gf t,m;gf_copy(t,n);gf_car(t);gf_car(t);gf_car(t);for(int j=0;j<2;j++){m[0]=t[0]-0xffed;for(int i=1;i<15;i++){m[i]=t[i]-0xffff-((m[i-1]>>16)&1);m[i-1]&=0xffff;}m[15]=t[15]-0x7fff-((m[14]>>16)&1);int flag=(int)((m[15]>>16)&1);m[14]&=0xffff;gf_sel(t,m,1-flag);}for(int i=0;i<16;i++){out[2*i]=(uint8_t)t[i];out[2*i+1]=(uint8_t)(t[i]>>8);}}
HD DI int gf_parity(const gf a){uint8_t d[32];gf_pack(d,a);return d[0]&1;}
HD DI void ge_add(gf p[4],gf q[4],const gf D2){gf a,b,c,d,e,f,g,h,t;gf_sub(a,p[1],p[0]);gf_sub(t,q[1],q[0]);gf_mul(a,a,t);gf_add(b,p[0],p[1]);gf_add(t,q[0],q[1]);gf_mul(b,b,t);gf_mul(c,p[3],q[3]);gf_mul(c,c,D2);gf_mul(d,p[2],q[2]);gf_add(d,d,d);gf_sub(e,b,a);gf_sub(f,d,c);gf_add(g,d,c);gf_add(h,b,a);gf_mul(p[0],e,f);gf_mul(p[1],h,g);gf_mul(p[2],g,f);gf_mul(p[3],e,h);}
HD DI void ge_swap(gf p[4],gf q[4],int flag){for(int i=0;i<4;i++)gf_sel(p[i],q[i],flag);}
HD DI void ge_basepoint(gf q[4]){
const int64_t x[16]={0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169};
for(int i=0;i<16;i++){q[0][i]=x[i];q[1][i]=(i==0?0x6658:0x6666);}gf_one(q[2]);gf_mul(q[3],q[0],q[1]);}
HD DI void ge_scalarmult_base_reference(gf p[4],const uint8_t s[32]){
gf q[4];ge_basepoint(q);gf_zero(p[0]);gf_one(p[1]);gf_one(p[2]);gf_zero(p[3]);
const int64_t d[16]={0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};gf D2;gf_add(D2,d,d);
for(int i=255;i>=0;i--){int b=(s[i>>3]>>(i&7))&1;ge_swap(p,q,b);ge_add(q,p,D2);ge_add(p,p,D2);ge_swap(p,q,b);}}
#include "ed25519_base_table.h"
// Window-4 fixed-base scalar multiplication, 64 nibble steps (4 doubles + 1 add).
// Table selection scans every entry without a secret-dependent branch/index.
// Reference ladder remains available with -DV4_BASELINE_ED for benchmarking.
HD DI void ge_scalarmult_base_w4(gf p[4],const uint8_t s[32]){
 const int64_t d[16]={0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};
 gf D2;gf_add(D2,d,d);
 gf_zero(p[0]);gf_one(p[1]);gf_one(p[2]);gf_zero(p[3]);
 for(int digit=63;digit>=0;digit--){
   if(digit!=63){
     ge_add(p,p,D2);ge_add(p,p,D2);ge_add(p,p,D2);ge_add(p,p,D2);
   }
   unsigned nibble=(unsigned)((s[digit>>1]>>((digit&1)*4))&15);
   gf q[4];for(int c=0;c<4;c++)gf_zero(q[c]);
   for(unsigned t=0;t<16;t++){
     const int64_t mask=-(int64_t)(t==nibble);
     for(int c=0;c<4;c++)for(int k=0;k<16;k++){
       q[c][k] |= ED25519_BASE_W4[t][c][k] & mask;
     }
   }
   ge_add(p,q,D2);
 }
}

#if defined(V9_ED_COMB)
#ifdef V10_PACKED_NIELS
#include "ed25519_comb_packed.h"
#else
#include "ed25519_comb_table.h"
#endif
// Addition of an extended Edwards point P and an AFFINE precomputed Niels Q.
// Precomputed triple stores Y-X, Y+X, 2*d*X*Y; Z_Q is implicitly 1.
// This replaces 9 generic field multiplications by 7 and avoids loading X/Y/Z/T.
HD DI void ge_add_niels(gf p[4], const gf q[3]){
 gf a,b,c,d,e,f,g,h,t;
 gf_sub(a,p[1],p[0]);gf_mul(a,a,q[0]);
 gf_add(b,p[1],p[0]);gf_mul(b,b,q[1]);
 gf_mul(c,p[3],q[2]);
 gf_add(d,p[2],p[2]);
 gf_sub(e,b,a);gf_sub(f,d,c);gf_add(g,d,c);gf_add(h,b,a);
 gf_mul(t,e,f);gf_copy(p[0],t);
 gf_mul(t,g,h);gf_copy(p[1],t);
 gf_mul(t,g,f);gf_copy(p[2],t);
 gf_mul(t,e,h);gf_copy(p[3],t);
}
// Doubling in extended Edwards coordinates: 4 squares + 4 multiplies;
// the reference ge_add(p,p) does 9 full multiplies.
HD DI void ge_double_fast(gf p[4]){
 gf a,b,c,d,e,f,g,h,t;
 gf_sq(a,p[0]);gf_sq(b,p[1]);gf_sq(c,p[2]);gf_add(c,c,c);
 for(int i=0;i<16;i++)d[i]=-a[i];
 gf_add(t,p[0],p[1]);gf_sq(e,t);gf_sub(e,e,a);gf_sub(e,e,b);
 gf_add(g,d,b);gf_sub(f,g,c);gf_sub(h,d,b);
 gf_mul(t,e,f);gf_copy(p[0],t);
 gf_mul(t,g,h);gf_copy(p[1],t);
 gf_mul(t,g,f);gf_copy(p[2],t);
 gf_mul(t,e,h);gf_copy(p[3],t);
}
// All threads of a warp load the same PUBLIC index i,j (good for constant cache).
// Selection depends on a secret nibble, therefore constant-time scan through 8
// entries; abs is only used in a compare, never in a memory address.
HD DI void ge_select_niels(gf q[3],int i,int signed_digit){
 const int sign = signed_digit < 0;
 const int absdigit = sign ? -signed_digit : signed_digit;
#ifdef V10_PACKED_NIELS
 // One 32-bit table word carries two 16-bit limbs.  Selection scans ALL
 // eight public precomputed points regardless of the secret signed digit.
 // This halves the number of table reads without secret-dependent addressing.
 for(int k=0;k<8;k++){
   uint32_t m=0,n=0,o=0;
   for(int t=0;t<8;t++){
     const uint32_t mask=0U-(uint32_t)(absdigit==t+1);
     m |= ED25519_BASE_NIELS_PACKED[i][t][0][k] & mask;
     n |= ED25519_BASE_NIELS_PACKED[i][t][1][k] & mask;
     o |= ED25519_BASE_NIELS_PACKED[i][t][2][k] & mask;
   }
   q[0][2*k]=(int64_t)(m&0xffffU);q[0][2*k+1]=(int64_t)(m>>16);
   q[1][2*k]=(int64_t)(n&0xffffU);q[1][2*k+1]=(int64_t)(n>>16);
   q[2][2*k]=(int64_t)(o&0xffffU);q[2][2*k+1]=(int64_t)(o>>16);
 }
#else
 for(int k=0;k<16;k++){
   uint64_t m=0,n=0,o=0;
   for(int t=0;t<8;t++){
     const uint64_t mask=(uint64_t)-(int64_t)(absdigit==t+1);
     m |= ((uint64_t)ED25519_BASE_NIELS_32X8[i][t][0][k]) & mask;
     n |= ((uint64_t)ED25519_BASE_NIELS_32X8[i][t][1][k]) & mask;
     o |= ((uint64_t)ED25519_BASE_NIELS_32X8[i][t][2][k]) & mask;
   }
   q[0][k]=(int64_t)m;
   q[1][k]=(int64_t)n;
   q[2][k]=(int64_t)o;
 }
#endif
 // Q=0 is represented by neutral Niels (1,1,0); no conditional branch.
 q[0][0]+=(absdigit==0);q[1][0]+=(absdigit==0);
 // -Q means swap (Y-X) and (Y+X), then negate 2*d*X*Y.
 const int64_t swapmask=-(int64_t)sign;
 for(int k=0;k<16;k++){
   const int64_t swap=(q[0][k]^q[1][k])&swapmask;
   q[0][k]^=swap;q[1][k]^=swap;
   q[2][k]=(q[2][k]^swapmask)+sign;
 }
}
HD DI void ge_scalarmult_base_comb(gf p[4],const uint8_t s[32]){
 int8_t e[64];
 for(int i=0;i<64;i++)e[i]=(int8_t)((s[i>>1]>>((i&1)*4))&15);
 int carry=0;
 for(int i=0;i<63;i++){
   const int x=(int)e[i]+carry;
   carry=(x+8)>>4;
   e[i]=(int8_t)(x-(carry<<4));
 }
 e[63]=(int8_t)((int)e[63]+carry);
 gf_zero(p[0]);gf_one(p[1]);gf_one(p[2]);gf_zero(p[3]);
 for(int i=1;i<64;i+=2){
   gf q[3];ge_select_niels(q,i>>1,e[i]);ge_add_niels(p,q);
 }
#ifdef V9_ED_SLOW_DOUBLE
 const int64_t d[16]={0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203};
 gf D2;gf_add(D2,d,d);
 for(int j=0;j<4;j++)ge_add(p,p,D2);
#else
 for(int j=0;j<4;j++)ge_double_fast(p);
#endif
 for(int i=0;i<64;i+=2){
   gf q[3];ge_select_niels(q,i>>1,e[i]);ge_add_niels(p,q);
 }
}
#endif // V9_ED_COMB

HD DI void ge_scalarmult_base(gf p[4],const uint8_t s[32]){
#ifdef V9_ED_COMB
 ge_scalarmult_base_comb(p,s);
#elif defined(V4_BASELINE_ED)
 ge_scalarmult_base_reference(p,s);
#else
 ge_scalarmult_base_w4(p,s);
#endif
}
HD DI void ge_pack(uint8_t out[32],gf p[4]){gf zi,tx,ty;gf_inv(zi,p[2]);gf_mul(tx,p[0],zi);gf_mul(ty,p[1],zi);gf_pack(out,ty);out[31]^=(uint8_t)(gf_parity(tx)<<7);}
HD DI void ed25519_clamp_seed(const uint8_t seed[32],uint8_t scalar[32]){
 uint8_t h[64];sha512_short(seed,32,h);
 h[0]&=248;h[31]&=127;h[31]|=64;
 for(int j=0;j<32;j++)scalar[j]=h[j];
}
HD DI void ed25519_from_clamped_scalar(const uint8_t scalar[32],uint8_t pub[32]){
 gf p[4];ge_scalarmult_base(p,scalar);ge_pack(pub,p);
}
HD DI void ed25519_pub(const uint8_t seed[32],uint8_t pub[32]){
 uint8_t scalar[32];ed25519_clamp_seed(seed,scalar);
 ed25519_from_clamped_scalar(scalar,pub);
}
