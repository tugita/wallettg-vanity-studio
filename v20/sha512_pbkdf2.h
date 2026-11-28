// WalletTg V20 - independent SHA-512/HMAC/PBKDF2 engine (CUDA + portable C++).
// Work-in-progress experimental backend, tested against standard BIP39 PBKDF2 vectors.
// Production wallet output still uses the V19.3 integration adapter for remaining stages.
// No shortcuts: exactly 2048 PBKDF2 iterations; no shortened salts or seeds.
#pragma once
#include <stdint.h>
#if defined(__CUDACC__)
#define V20_HD __device__ __forceinline__
#if defined(V20_NOINLINE_ENTRY)
#define V20_ENTRY __device__ __noinline__
#else
#define V20_ENTRY V20_HD
#endif
#define V20_CONSTANT __device__ __constant__
#else
#define V20_HD inline
#define V20_ENTRY inline
#define V20_CONSTANT static const
#endif
// V20.3: single-function inlining isolation. Never change SHA/HMAC math here.
#if defined(__CUDACC__) && defined(V203_NOINLINE_COMPRESS64)
#define V203_ATTR_C64 __device__ __noinline__
#else
#define V203_ATTR_C64 V20_HD
#endif
#if defined(__CUDACC__) && defined(V203_NOINLINE_COMPRESSBLOCK)
#define V203_ATTR_BLOCK __device__ __noinline__
#else
#define V203_ATTR_BLOCK V20_HD
#endif
#if defined(__CUDACC__) && defined(V203_NOINLINE_U1)
#define V203_ATTR_U1 __device__ __noinline__
#else
#define V203_ATTR_U1 V20_HD
#endif
namespace v20 {
V20_CONSTANT uint64_t k[80]={

0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL

};
V20_HD uint64_t rotr(const uint64_t x,const int n){return (x>>n)|(x<<(64-n));}
V20_HD uint64_t bswap(const uint8_t *p){uint64_t v=0;for(int i=0;i<8;i++)v=(v<<8)|p[i];return v;}
V20_HD void store(uint8_t *p,uint64_t x){for(int i=7;i>=0;--i){p[i]=(uint8_t)x;x>>=8;}}
V20_HD void iv(uint64_t s[8]){
 s[0]=0x6a09e667f3bcc908ULL;s[1]=0xbb67ae8584caa73bULL;
 s[2]=0x3c6ef372fe94f82bULL;s[3]=0xa54ff53a5f1d36f1ULL;
 s[4]=0x510e527fade682d1ULL;s[5]=0x9b05688c2b3e6c1fULL;
 s[6]=0x1f83d9abfb41bd6bULL;s[7]=0x5be0cd19137e2179ULL;
}
// One lane owns the full state. 8-way rotating state avoids 7 moves per SHA round.
// Distinct SHA512 compression backends for arbitrary 128-byte blocks and HMAC-64.
#define V20_S0(x) (rotr((x),1)^rotr((x),8)^((x)>>7))
#define V20_S1(x) (rotr((x),19)^rotr((x),61)^((x)>>6))
// CUDA 13.4 sm_89 has previously shown selftest divergence for a particular
// alternate boolean form in the legacy rotating-state backend. Use the
// conservative boolean form by default; opt-in alternatives require GPU KAT.
#if defined(V20_BOOLEAN_EXPERIMENTAL)
#define V20_CH(x,y,z) ((z)^((x)&((y)^(z))))
#define V20_MAJ(x,y,z) (((x)&(y))^(((x)^(y))&(z)))
#else
#define V20_CH(x,y,z) (((x)&(y))^(~(x)&(z)))
#define V20_MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#endif
#define V20_STEP(A,B,C,D,E,F,G,H,WT,IDX) do { \
 const uint64_t _t1=(H)+(rotr((E),14)^rotr((E),18)^rotr((E),41))+V20_CH((E),(F),(G))+k[(IDX)]+(WT); \
 const uint64_t _t2=(rotr((A),28)^rotr((A),34)^rotr((A),39))+V20_MAJ((A),(B),(C)); \
 (D)+=_t1; (H)=_t1+_t2; \
} while(0)

// General compression for HMAC ipad/opad and first U1 salt block.
V203_ATTR_BLOCK void compress_block(uint64_t s[8],const uint64_t *input){
 uint64_t w00=input[0];
 uint64_t w01=input[1];
 uint64_t w02=input[2];
 uint64_t w03=input[3];
 uint64_t w04=input[4];
 uint64_t w05=input[5];
 uint64_t w06=input[6];
 uint64_t w07=input[7];
 uint64_t w08=input[8];
 uint64_t w09=input[9];
 uint64_t w10=input[10];
 uint64_t w11=input[11];
 uint64_t w12=input[12];
 uint64_t w13=input[13];
 uint64_t w14=input[14];
 uint64_t w15=input[15];
 uint64_t a=s[0];
 uint64_t b=s[1];
 uint64_t c=s[2];
 uint64_t d=s[3];
 uint64_t e=s[4];
 uint64_t f=s[5];
 uint64_t g=s[6];
 uint64_t h=s[7];
#if defined(V20_UNROLL80) || defined(V207_STATIC64) || defined(V207_STATICBLOCK)
 V20_STEP(a,b,c,d,e,f,g,h,w00,0);
 V20_STEP(h,a,b,c,d,e,f,g,w01,1);
 V20_STEP(g,h,a,b,c,d,e,f,w02,2);
 V20_STEP(f,g,h,a,b,c,d,e,w03,3);
 V20_STEP(e,f,g,h,a,b,c,d,w04,4);
 V20_STEP(d,e,f,g,h,a,b,c,w05,5);
 V20_STEP(c,d,e,f,g,h,a,b,w06,6);
 V20_STEP(b,c,d,e,f,g,h,a,w07,7);
 V20_STEP(a,b,c,d,e,f,g,h,w08,8);
 V20_STEP(h,a,b,c,d,e,f,g,w09,9);
 V20_STEP(g,h,a,b,c,d,e,f,w10,10);
 V20_STEP(f,g,h,a,b,c,d,e,w11,11);
 V20_STEP(e,f,g,h,a,b,c,d,w12,12);
 V20_STEP(d,e,f,g,h,a,b,c,w13,13);
 V20_STEP(c,d,e,f,g,h,a,b,w14,14);
 V20_STEP(b,c,d,e,f,g,h,a,w15,15);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,16);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,17);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,18);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,19);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,20);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,21);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,22);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,23);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,24);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,25);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,26);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,27);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,28);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,29);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,30);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,31);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,32);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,33);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,34);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,35);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,36);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,37);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,38);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,39);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,40);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,41);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,42);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,43);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,44);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,45);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,46);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,47);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,48);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,49);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,50);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,51);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,52);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,53);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,54);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,55);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,56);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,57);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,58);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,59);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,60);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,61);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,62);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,63);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,64);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,65);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,66);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,67);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,68);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,69);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,70);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,71);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,72);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,73);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,74);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,75);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,76);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,77);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,78);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,79);
#else
 V20_STEP(a,b,c,d,e,f,g,h,w00,0);
 V20_STEP(h,a,b,c,d,e,f,g,w01,1);
 V20_STEP(g,h,a,b,c,d,e,f,w02,2);
 V20_STEP(f,g,h,a,b,c,d,e,w03,3);
 V20_STEP(e,f,g,h,a,b,c,d,w04,4);
 V20_STEP(d,e,f,g,h,a,b,c,w05,5);
 V20_STEP(c,d,e,f,g,h,a,b,w06,6);
 V20_STEP(b,c,d,e,f,g,h,a,w07,7);
 V20_STEP(a,b,c,d,e,f,g,h,w08,8);
 V20_STEP(h,a,b,c,d,e,f,g,w09,9);
 V20_STEP(g,h,a,b,c,d,e,f,w10,10);
 V20_STEP(f,g,h,a,b,c,d,e,w11,11);
 V20_STEP(e,f,g,h,a,b,c,d,w12,12);
 V20_STEP(d,e,f,g,h,a,b,c,w13,13);
 V20_STEP(c,d,e,f,g,h,a,b,w14,14);
 V20_STEP(b,c,d,e,f,g,h,a,w15,15);
 // V20.7: specialize loop groups to reduce uniform-address arithmetic.
 // Compile-time selection. No cryptographic rounds or PBKDF2 iterations are removed.
 #if defined(__CUDACC__)
  #if defined(V207_UNROLL4)
   #pragma unroll 4
  #elif defined(V207_UNROLL2)
   #pragma unroll 2
  #else
   #pragma unroll 1
  #endif
 #endif
 for(int group=1;group<5;++group){
  w00+=V20_S0(w01)+w09+V20_S1(w14);
  V20_STEP(a,b,c,d,e,f,g,h,w00,group*16+0);
  w01+=V20_S0(w02)+w10+V20_S1(w15);
  V20_STEP(h,a,b,c,d,e,f,g,w01,group*16+1);
  w02+=V20_S0(w03)+w11+V20_S1(w00);
  V20_STEP(g,h,a,b,c,d,e,f,w02,group*16+2);
  w03+=V20_S0(w04)+w12+V20_S1(w01);
  V20_STEP(f,g,h,a,b,c,d,e,w03,group*16+3);
  w04+=V20_S0(w05)+w13+V20_S1(w02);
  V20_STEP(e,f,g,h,a,b,c,d,w04,group*16+4);
  w05+=V20_S0(w06)+w14+V20_S1(w03);
  V20_STEP(d,e,f,g,h,a,b,c,w05,group*16+5);
  w06+=V20_S0(w07)+w15+V20_S1(w04);
  V20_STEP(c,d,e,f,g,h,a,b,w06,group*16+6);
  w07+=V20_S0(w08)+w00+V20_S1(w05);
  V20_STEP(b,c,d,e,f,g,h,a,w07,group*16+7);
  w08+=V20_S0(w09)+w01+V20_S1(w06);
  V20_STEP(a,b,c,d,e,f,g,h,w08,group*16+8);
  w09+=V20_S0(w10)+w02+V20_S1(w07);
  V20_STEP(h,a,b,c,d,e,f,g,w09,group*16+9);
  w10+=V20_S0(w11)+w03+V20_S1(w08);
  V20_STEP(g,h,a,b,c,d,e,f,w10,group*16+10);
  w11+=V20_S0(w12)+w04+V20_S1(w09);
  V20_STEP(f,g,h,a,b,c,d,e,w11,group*16+11);
  w12+=V20_S0(w13)+w05+V20_S1(w10);
  V20_STEP(e,f,g,h,a,b,c,d,w12,group*16+12);
  w13+=V20_S0(w14)+w06+V20_S1(w11);
  V20_STEP(d,e,f,g,h,a,b,c,w13,group*16+13);
  w14+=V20_S0(w15)+w07+V20_S1(w12);
  V20_STEP(c,d,e,f,g,h,a,b,w14,group*16+14);
  w15+=V20_S0(w00)+w08+V20_S1(w13);
  V20_STEP(b,c,d,e,f,g,h,a,w15,group*16+15);
 }
#endif
 s[0]+=a;
 s[1]+=b;
 s[2]+=c;
 s[3]+=d;
 s[4]+=e;
 s[5]+=f;
 s[6]+=g;
 s[7]+=h;
}

// Repeated fixed 64-byte payload compression, padded automatically: 8 variable + 8 fixed words.
V203_ATTR_C64 void compress64(uint64_t s[8],const uint64_t *input){
 uint64_t w00=input[0];
 uint64_t w01=input[1];
 uint64_t w02=input[2];
 uint64_t w03=input[3];
 uint64_t w04=input[4];
 uint64_t w05=input[5];
 uint64_t w06=input[6];
 uint64_t w07=input[7];
 uint64_t w08=0x8000000000000000ULL;
 uint64_t w09=0ULL;
 uint64_t w10=0ULL;
 uint64_t w11=0ULL;
 uint64_t w12=0ULL;
 uint64_t w13=0ULL;
 uint64_t w14=0ULL;
 uint64_t w15=1536ULL;
 uint64_t a=s[0];
 uint64_t b=s[1];
 uint64_t c=s[2];
 uint64_t d=s[3];
 uint64_t e=s[4];
 uint64_t f=s[5];
 uint64_t g=s[6];
 uint64_t h=s[7];
#if defined(V20_UNROLL80)
 V20_STEP(a,b,c,d,e,f,g,h,w00,0);
 V20_STEP(h,a,b,c,d,e,f,g,w01,1);
 V20_STEP(g,h,a,b,c,d,e,f,w02,2);
 V20_STEP(f,g,h,a,b,c,d,e,w03,3);
 V20_STEP(e,f,g,h,a,b,c,d,w04,4);
 V20_STEP(d,e,f,g,h,a,b,c,w05,5);
 V20_STEP(c,d,e,f,g,h,a,b,w06,6);
 V20_STEP(b,c,d,e,f,g,h,a,w07,7);
 V20_STEP(a,b,c,d,e,f,g,h,w08,8);
 V20_STEP(h,a,b,c,d,e,f,g,w09,9);
 V20_STEP(g,h,a,b,c,d,e,f,w10,10);
 V20_STEP(f,g,h,a,b,c,d,e,w11,11);
 V20_STEP(e,f,g,h,a,b,c,d,w12,12);
 V20_STEP(d,e,f,g,h,a,b,c,w13,13);
 V20_STEP(c,d,e,f,g,h,a,b,w14,14);
 V20_STEP(b,c,d,e,f,g,h,a,w15,15);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,16);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,17);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,18);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,19);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,20);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,21);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,22);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,23);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,24);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,25);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,26);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,27);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,28);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,29);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,30);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,31);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,32);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,33);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,34);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,35);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,36);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,37);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,38);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,39);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,40);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,41);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,42);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,43);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,44);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,45);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,46);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,47);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,48);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,49);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,50);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,51);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,52);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,53);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,54);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,55);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,56);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,57);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,58);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,59);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,60);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,61);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,62);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,63);
 w00 += V20_S0(w01)+w09+V20_S1(w14);
 V20_STEP(a,b,c,d,e,f,g,h,w00,64);
 w01 += V20_S0(w02)+w10+V20_S1(w15);
 V20_STEP(h,a,b,c,d,e,f,g,w01,65);
 w02 += V20_S0(w03)+w11+V20_S1(w00);
 V20_STEP(g,h,a,b,c,d,e,f,w02,66);
 w03 += V20_S0(w04)+w12+V20_S1(w01);
 V20_STEP(f,g,h,a,b,c,d,e,w03,67);
 w04 += V20_S0(w05)+w13+V20_S1(w02);
 V20_STEP(e,f,g,h,a,b,c,d,w04,68);
 w05 += V20_S0(w06)+w14+V20_S1(w03);
 V20_STEP(d,e,f,g,h,a,b,c,w05,69);
 w06 += V20_S0(w07)+w15+V20_S1(w04);
 V20_STEP(c,d,e,f,g,h,a,b,w06,70);
 w07 += V20_S0(w08)+w00+V20_S1(w05);
 V20_STEP(b,c,d,e,f,g,h,a,w07,71);
 w08 += V20_S0(w09)+w01+V20_S1(w06);
 V20_STEP(a,b,c,d,e,f,g,h,w08,72);
 w09 += V20_S0(w10)+w02+V20_S1(w07);
 V20_STEP(h,a,b,c,d,e,f,g,w09,73);
 w10 += V20_S0(w11)+w03+V20_S1(w08);
 V20_STEP(g,h,a,b,c,d,e,f,w10,74);
 w11 += V20_S0(w12)+w04+V20_S1(w09);
 V20_STEP(f,g,h,a,b,c,d,e,w11,75);
 w12 += V20_S0(w13)+w05+V20_S1(w10);
 V20_STEP(e,f,g,h,a,b,c,d,w12,76);
 w13 += V20_S0(w14)+w06+V20_S1(w11);
 V20_STEP(d,e,f,g,h,a,b,c,w13,77);
 w14 += V20_S0(w15)+w07+V20_S1(w12);
 V20_STEP(c,d,e,f,g,h,a,b,w14,78);
 w15 += V20_S0(w00)+w08+V20_S1(w13);
 V20_STEP(b,c,d,e,f,g,h,a,w15,79);
#else
 V20_STEP(a,b,c,d,e,f,g,h,w00,0);
 V20_STEP(h,a,b,c,d,e,f,g,w01,1);
 V20_STEP(g,h,a,b,c,d,e,f,w02,2);
 V20_STEP(f,g,h,a,b,c,d,e,w03,3);
 V20_STEP(e,f,g,h,a,b,c,d,w04,4);
 V20_STEP(d,e,f,g,h,a,b,c,w05,5);
 V20_STEP(c,d,e,f,g,h,a,b,w06,6);
 V20_STEP(b,c,d,e,f,g,h,a,w07,7);
 V20_STEP(a,b,c,d,e,f,g,h,w08,8);
 V20_STEP(h,a,b,c,d,e,f,g,w09,9);
 V20_STEP(g,h,a,b,c,d,e,f,w10,10);
 V20_STEP(f,g,h,a,b,c,d,e,w11,11);
 V20_STEP(e,f,g,h,a,b,c,d,w12,12);
 V20_STEP(d,e,f,g,h,a,b,c,w13,13);
 V20_STEP(c,d,e,f,g,h,a,b,w14,14);
 V20_STEP(b,c,d,e,f,g,h,a,w15,15);
 // V20.7: specialize loop groups to reduce uniform-address arithmetic.
 // Compile-time selection. No cryptographic rounds or PBKDF2 iterations are removed.
 #if defined(__CUDACC__)
  #if defined(V207_UNROLL4)
   #pragma unroll 4
  #elif defined(V207_UNROLL2)
   #pragma unroll 2
  #else
   #pragma unroll 1
  #endif
 #endif
 for(int group=1;group<5;++group){
  w00+=V20_S0(w01)+w09+V20_S1(w14);
  V20_STEP(a,b,c,d,e,f,g,h,w00,group*16+0);
  w01+=V20_S0(w02)+w10+V20_S1(w15);
  V20_STEP(h,a,b,c,d,e,f,g,w01,group*16+1);
  w02+=V20_S0(w03)+w11+V20_S1(w00);
  V20_STEP(g,h,a,b,c,d,e,f,w02,group*16+2);
  w03+=V20_S0(w04)+w12+V20_S1(w01);
  V20_STEP(f,g,h,a,b,c,d,e,w03,group*16+3);
  w04+=V20_S0(w05)+w13+V20_S1(w02);
  V20_STEP(e,f,g,h,a,b,c,d,w04,group*16+4);
  w05+=V20_S0(w06)+w14+V20_S1(w03);
  V20_STEP(d,e,f,g,h,a,b,c,w05,group*16+5);
  w06+=V20_S0(w07)+w15+V20_S1(w04);
  V20_STEP(c,d,e,f,g,h,a,b,w06,group*16+6);
  w07+=V20_S0(w08)+w00+V20_S1(w05);
  V20_STEP(b,c,d,e,f,g,h,a,w07,group*16+7);
  w08+=V20_S0(w09)+w01+V20_S1(w06);
  V20_STEP(a,b,c,d,e,f,g,h,w08,group*16+8);
  w09+=V20_S0(w10)+w02+V20_S1(w07);
  V20_STEP(h,a,b,c,d,e,f,g,w09,group*16+9);
  w10+=V20_S0(w11)+w03+V20_S1(w08);
  V20_STEP(g,h,a,b,c,d,e,f,w10,group*16+10);
  w11+=V20_S0(w12)+w04+V20_S1(w09);
  V20_STEP(f,g,h,a,b,c,d,e,w11,group*16+11);
  w12+=V20_S0(w13)+w05+V20_S1(w10);
  V20_STEP(e,f,g,h,a,b,c,d,w12,group*16+12);
  w13+=V20_S0(w14)+w06+V20_S1(w11);
  V20_STEP(d,e,f,g,h,a,b,c,w13,group*16+13);
  w14+=V20_S0(w15)+w07+V20_S1(w12);
  V20_STEP(c,d,e,f,g,h,a,b,w14,group*16+14);
  w15+=V20_S0(w00)+w08+V20_S1(w13);
  V20_STEP(b,c,d,e,f,g,h,a,w15,group*16+15);
 }
#endif
 s[0]+=a;
 s[1]+=b;
 s[2]+=c;
 s[3]+=d;
 s[4]+=e;
 s[5]+=f;
 s[6]+=g;
 s[7]+=h;
}

struct Hmac {uint64_t inner[8],outer[8];};
V20_HD void init(Hmac &ctx,const uint8_t* key,const int len){
 uint64_t x[16],y[16];
 for(int i=0;i<16;i++){x[i]=0x3636363636363636ULL;y[i]=0x5c5c5c5c5c5c5c5cULL;}
 for(int i=0;i<len;i++){
  const uint64_t b=(uint64_t)key[i]<<(56-8*(i&7));
  x[i>>3]^=b;y[i>>3]^=b;
 }
 iv(ctx.inner);compress_block(ctx.inner,x);
 iv(ctx.outer);compress_block(ctx.outer,y);
}
V203_ATTR_U1 void hmac_u1(const Hmac &ctx,uint64_t out[8]){
 // Exactly salt="mnemonic" || BE32(1) and SHA512 padding for 140 total bytes.
 uint64_t b[16];b[0]=0x6d6e656d6f6e6963ULL;b[1]=0x0000000180000000ULL;
 for(int i=2;i<15;i++)b[i]=0ULL;b[15]=1120ULL;
 uint64_t h[8];for(int i=0;i<8;i++)h[i]=ctx.inner[i];
 compress_block(h,b);
 for(int i=0;i<8;i++)out[i]=ctx.outer[i];
 compress64(out,h);
}
// Test compiler inlining separately from the fully inlined PBKDF2 entry.
// This is NOT an algorithmic shortcut: all SHA-512 rounds are retained.
#if defined(V202_NOINLINE_HMAC) && defined(__CUDACC__)
#define V202_HMAC_ENTRY __device__ __noinline__
#else
#define V202_HMAC_ENTRY V20_HD
#endif
V202_HMAC_ENTRY void hmac_u64(const Hmac &ctx,const uint64_t in[8],uint64_t out[8]){
 uint64_t h[8];
 for(int i=0;i<8;i++)h[i]=ctx.inner[i];
 compress64(h,in);
 for(int i=0;i<8;i++)out[i]=ctx.outer[i];
 compress64(out,h);
}
// 2048 complete HMAC iterations; 1 output block = 64 bytes.
V20_ENTRY void pbkdf2_bip39(const uint8_t *password,const int plen,uint8_t out[64]){
 if(plen<0 || plen>128){for(int i=0;i<64;i++)out[i]=0;return;}
 Hmac ctx;init(ctx,password,plen);
#if defined(V202_PINGPONG)
 // No in/out aliasing: two independent 8-word HMAC buffers.
 // First U1, then 1023 pairs (U2..U2047), then U2048.
 uint64_t u0[8],u1[8],acc[8];
 hmac_u1(ctx,u0);
 for(int j=0;j<8;j++)acc[j]=u0[j];
#if defined(__CUDACC__)
#pragma unroll 1
#endif
 for(int pair=0;pair<1023;pair++){
  hmac_u64(ctx,u0,u1);
  for(int j=0;j<8;j++)acc[j]^=u1[j];
  hmac_u64(ctx,u1,u0);
  for(int j=0;j<8;j++)acc[j]^=u0[j];
 }
 hmac_u64(ctx,u0,u1);
 for(int j=0;j<8;j++)acc[j]^=u1[j];
#else
 uint64_t u[8],acc[8];
 hmac_u1(ctx,u);
 for(int i=0;i<8;i++)acc[i]=u[i];
 for(int iteration=1;iteration<2048;iteration++){
  hmac_u64(ctx,u,u);
  for(int j=0;j<8;j++)acc[j]^=u[j];
 }
#endif
 for(int i=0;i<8;i++)store(out+i*8,acc[i]);
}
#undef V202_HMAC_ENTRY
#undef V20_STEP
#undef V20_S0
#undef V20_S1
#undef V20_CH
#undef V20_MAJ
} // namespace v20
#undef V20_ENTRY
#undef V20_HD
#undef V20_CONSTANT
#undef V203_ATTR_C64
#undef V203_ATTR_BLOCK
#undef V203_ATTR_U1
