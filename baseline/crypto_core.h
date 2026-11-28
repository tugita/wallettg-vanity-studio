#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __CUDACC__
#define HD __device__
#define DI __forceinline__
#define CONST_GPU __device__ __constant__
#else
#define HD
#define DI inline
#define CONST_GPU static const
#endif

CONST_GPU uint64_t SHA512K[80] = {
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
CONST_GPU uint32_t SHA256K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
HD DI uint64_t ror64(uint64_t v,int n){
#if defined(V8_FUNNEL_ROR) && defined(__CUDA_ARCH__)
 // On SM89 one 32-bit funnel shift handles each 32-bit half of a 64-bit ROR.
 // This is a GPU-only research path; CUDA selftests are mandatory.
 uint32_t lo=(uint32_t)v,hi=(uint32_t)(v>>32);
 if(n>=32){uint32_t tmp=lo;lo=hi;hi=tmp;n-=32;}
 if(n==0)return ((uint64_t)hi<<32)|lo;
 uint32_t ol=__funnelshift_rc(lo,hi,(unsigned)n);
 uint32_t oh=__funnelshift_rc(hi,lo,(unsigned)n);
 return ((uint64_t)oh<<32)|ol;
#else
 return (v>>n)|(v<<(64-n));
#endif
}
HD DI uint32_t ror32(uint32_t v,int n){return (v>>n)|(v<<(32-n));}
HD DI uint64_t load64(const uint8_t*b){uint64_t r=0;for(int i=0;i<8;i++)r=(r<<8)|b[i];return r;}
HD DI uint32_t load32(const uint8_t*b){return ((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];}
HD DI void store64(uint8_t*b,uint64_t v){for(int i=7;i>=0;i--){b[i]=(uint8_t)v;v>>=8;}}
HD DI void store32(uint8_t*b,uint32_t v){for(int i=3;i>=0;i--){b[i]=(uint8_t)v;v>>=8;}}
HD DI void state512(uint64_t*s){const uint64_t a[8]={0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};for(int i=0;i<8;i++)s[i]=a[i];}
HD DI void state256(uint32_t*s){const uint32_t a[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};for(int i=0;i<8;i++)s[i]=a[i];}
#if defined(V8_REG_RING16) || defined(V8_REG_RING80)
#include "sha512_register_ring.h"
#endif
#if defined(V208_LOP3_CH) || defined(V208_LOP3_MAJ)
#include "sha512_lop3_cuda.h"
#endif
#if defined(V12_ROTATE8)
#include "sha512_rotate8.h"
#endif
#if defined(V11_FIXED64)
#include "sha512_fixed64.h"
#endif
#if defined(V19_SHA32)
#include "sha512_v19_split32.h"
#endif
// V5 experimental: tile SHA-512 schedule into five 16-round groups.
// Inner indices become compile-time constants once the compiler unrolls the group;
// the old implementation indexes its 16-word ring by dynamic t&15.
// No rounds omitted, no secret-dependent branches or memory accesses.
HD DI void compress512_words(uint64_t *state,uint64_t w[16]){
#if defined(V12_ROTATE8)
 compress512_rotate8(state,w);
 return;
#elif defined(V8_REG_RING16) || defined(V8_REG_RING80)
 compress512_reg_ring(state,w);
 return;
#else
 uint64_t a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
#ifdef V5_SCHED16
 for(int group=0;group<5;group++){
  // Unroll only 16 (not all 80) rounds: limits code size and register pressure.
#ifdef __CUDACC__
#ifdef V5_SCHED16_SAFE
#pragma unroll 1
#else
#pragma unroll 16
#endif
#endif
  for(int j=0;j<16;j++){
   // Conservative mode retains V4's exact index expressions while walking
   // the same 5 x 16 groups. This isolates CUDA's loop-unrolling behavior.
   uint64_t wt;
#ifdef V5_SCHED16_SAFE
   const int t = group*16+j;
   if(t<16)wt=w[t];
   else{
    int idx=t&15;
    uint64_t x=w[(t-15)&15],y=w[(t-2)&15];
    wt=w[idx]+(ror64(x,1)^ror64(x,8)^(x>>7))+w[(t-7)&15]+(ror64(y,19)^ror64(y,61)^(y>>6));
    w[idx]=wt;
   }
#else
   if(group==0){wt=w[j];}
   else{
    const uint64_t x=w[(j+1)&15], y=w[(j+14)&15];
    wt=w[j]+(ror64(x,1)^ror64(x,8)^(x>>7))+w[(j+9)&15]+(ror64(y,19)^ror64(y,61)^(y>>6));
    w[j]=wt;
   }
#endif
   const uint64_t T1=h+(ror64(e,14)^ror64(e,18)^ror64(e,41))+((e&f)^(~e&g))+SHA512K[group*16+j]+wt;
   const uint64_t T2=(ror64(a,28)^ror64(a,34)^ror64(a,39))+((a&b)^(a&c)^(b&c));
   h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2;
  }
 }
#else
 for(int t=0;t<80;t++){
  uint64_t wt;
  if(t<16)wt=w[t];
  else{
   int j=t&15;uint64_t x=w[(t-15)&15],y=w[(t-2)&15];
   wt=w[j]+(ror64(x,1)^ror64(x,8)^(x>>7))+w[(t-7)&15]+(ror64(y,19)^ror64(y,61)^(y>>6));w[j]=wt;
  }
  const uint64_t T1=h+(ror64(e,14)^ror64(e,18)^ror64(e,41))+((e&f)^(~e&g))+SHA512K[t]+wt;
  const uint64_t T2=(ror64(a,28)^ror64(a,34)^ror64(a,39))+((a&b)^(a&c)^(b&c));
  h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2;
 }
#endif
 state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
#endif
}
HD DI void compress512(uint64_t *state,const uint8_t *block){uint64_t w[16];for(int i=0;i<16;i++)w[i]=load64(block+8*i);compress512_words(state,w);}
#ifdef V10_SHA256_RING
#include "sha256_register_ring.h"
#endif
HD DI void compress256(uint32_t *state,const uint8_t *block){
#ifdef V10_SHA256_RING
 compress256_reg_ring(state,block);return;
#else
uint32_t w[16];for(int i=0;i<16;i++)w[i]=load32(block+4*i);uint32_t a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
for(int t=0;t<64;t++){uint32_t wt;if(t<16)wt=w[t];else{int j=t&15;uint32_t x=w[(t-15)&15],y=w[(t-2)&15];wt=w[j]+(ror32(x,7)^ror32(x,18)^(x>>3))+w[(t-7)&15]+(ror32(y,17)^ror32(y,19)^(y>>10));w[j]=wt;}
uint32_t T1=h+(ror32(e,6)^ror32(e,11)^ror32(e,25))+((e&f)^(~e&g))+SHA256K[t]+wt;
uint32_t T2=(ror32(a,2)^ror32(a,13)^ror32(a,22))+((a&b)^(a&c)^(b&c));h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2;}
state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
#endif
}
// Supports short messages only; all WalletTg messages used by this search are <= 128 bytes.
HD DI void sha512_short(const uint8_t*msg,int len,uint8_t out[64]){uint64_t h[8];state512(h);uint8_t block[256];for(int i=0;i<256;i++)block[i]=0;for(int i=0;i<len;i++)block[i]=msg[i];block[len]=0x80;store64(block+(len<112?120:248),(uint64_t)len*8);compress512(h,block);if(len>=112)compress512(h,block+128);for(int i=0;i<8;i++)store64(out+8*i,h[i]);}
HD DI void sha256_short(const uint8_t*msg,int len,uint8_t out[32]){uint32_t h[8];state256(h);uint8_t block[128];for(int i=0;i<128;i++)block[i]=0;for(int i=0;i<len;i++)block[i]=msg[i];block[len]=0x80;store64(block+(len<56?56:120),(uint64_t)len*8);compress256(h,block);if(len>=56)compress256(h,block+64);for(int i=0;i<8;i++)store32(out+4*i,h[i]);}
// Caches the two 128-byte keyed block compressions; PBKDF2 needs 2048 HMACs per candidate.
struct Hmac512 {uint64_t inner[8],outer[8];};
HD DI void hmac512_init(Hmac512 &ctx,const uint8_t*key,int len){uint8_t b[128];for(int i=0;i<128;i++)b[i]=(i<len?key[i]:0)^0x36;state512(ctx.inner);compress512(ctx.inner,b);for(int i=0;i<128;i++)b[i]=(i<len?key[i]:0)^0x5c;state512(ctx.outer);compress512(ctx.outer,b);}
// Fast fixed-length HMAC (payload <= 64 bytes). Avoids 128-byte staging buffers
// and 128-byte clearing on each of the 2048 PBKDF2 iterations.
HD DI void hmac512_eval(const Hmac512 &ctx,const uint8_t*msg,int len,uint8_t out[64]){
 uint64_t w[16];for(int i=0;i<16;i++)w[i]=0;
 for(int i=0;i<len;i++)w[i>>3] |= (uint64_t)msg[i] << (56-8*(i&7));
 w[len>>3] |= (uint64_t)0x80 << (56-8*(len&7));
 w[15]=(uint64_t)(128+len)*8;
 uint64_t s[8];for(int i=0;i<8;i++)s[i]=ctx.inner[i];compress512_words(s,w);
 for(int i=0;i<16;i++)w[i]=0;
 for(int i=0;i<8;i++)w[i]=s[i];w[8]=0x8000000000000000ULL;w[15]=1536;
 for(int i=0;i<8;i++)s[i]=ctx.outer[i];compress512_words(s,w);
 for(int i=0;i<8;i++)store64(out+8*i,s[i]);
}
#include "sha512_trimmed_hmac64.h"
// PBKDF2 hot path: each subsequent HMAC input is EXACTLY 64 bytes.
// Process the chaining digest in SHA-512's native big-endian uint64_t words,
// avoiding 64 byte-wise shifts/ORs, per-iteration byte serialization and 64 XORs.
// Keep the per-password ipad/opad compression states cached in Hmac512.
HD DI void hmac512_eval64_words(const Hmac512 &ctx,const uint64_t in[8],uint64_t out[8]){
 uint64_t w[16];
 for(int j=0;j<8;j++)w[j]=in[j];
 w[8]=0x8000000000000000ULL;
 for(int j=9;j<15;j++)w[j]=0;
 w[15]=1536ULL;  // (128-byte ipad block + 64-byte message) * 8 bits
 uint64_t s[8];
 for(int j=0;j<8;j++)s[j]=ctx.inner[j];
#if defined(V211_TRIM64)
 compress512_trimmed_hmac64(s,in);
#elif defined(V19_SHA32)
 compress512_v19_split32(s,in);
#elif defined(V11_FIXED64)
 compress512_fixed64(s,in);
#else
 compress512_words(s,w);
#endif
 for(int j=0;j<8;j++)w[j]=s[j];
 w[8]=0x8000000000000000ULL;
 for(int j=9;j<15;j++)w[j]=0;
 w[15]=1536ULL;  // (128-byte opad block + 64-byte inner digest) * 8
 for(int j=0;j<8;j++)s[j]=ctx.outer[j];
#if defined(V211_TRIM64)
 compress512_trimmed_hmac64(s,w);
#elif defined(V19_SHA32)
 compress512_v19_split32(s,w);
#elif defined(V11_FIXED64)
 compress512_fixed64(s,w);
#else
 compress512_words(s,w);
#endif
 for(int j=0;j<8;j++)out[j]=s[j];
}
HD DI void hmac512(const uint8_t*k,int klen,const uint8_t*m,int mlen,uint8_t out[64]){Hmac512 c;hmac512_init(c,k,klen);hmac512_eval(c,m,mlen,out);}
// WalletTg V7 experimental BIP39 U1. The salt is always ASCII "mnemonic"
// followed by BE32(1), and BIP39 passphrase is empty. Construct the inner
// SHA-512 message schedule in native 64-bit words rather than a byte array.
// This does NOT change PBKDF2 iteration count or any cryptographic input.
HD DI void hmac512_bip39_u1(const Hmac512 &ctx,uint64_t output[8]){
 uint64_t w[16];
 w[0]=0x6d6e656d6f6e6963ULL; // "mnemonic"
 w[1]=0x0000000180000000ULL; // 00000001 then SHA512 padding bit
 for(int j=2;j<15;j++)w[j]=0;
 w[15]=1120ULL; // (128 + 12) * 8
 uint64_t s[8];
 for(int j=0;j<8;j++)s[j]=ctx.inner[j];
 compress512_words(s,w);
 for(int j=0;j<8;j++)w[j]=s[j];
 w[8]=0x8000000000000000ULL;
 for(int j=9;j<15;j++)w[j]=0;
 w[15]=1536ULL;
 for(int j=0;j<8;j++)s[j]=ctx.outer[j];
 compress512_words(s,w);
 for(int j=0;j<8;j++)output[j]=s[j];
}
HD DI void pbkdf2_bip39(const uint8_t*password,int plen,uint8_t out[64]){
#ifdef V4_BASELINE_PBKDF2
 Hmac512 ctx;hmac512_init(ctx,password,plen);
 const uint8_t salt[12]={'m','n','e','m','o','n','i','c',0,0,0,1};
 uint8_t u[64];hmac512_eval(ctx,salt,12,u);
 for(int j=0;j<64;j++)out[j]=u[j];
 for(int iter=1;iter<2048;iter++){
   hmac512_eval(ctx,u,64,u);
   for(int j=0;j<64;j++)out[j]^=u[j];
 }
#else
 Hmac512 ctx;hmac512_init(ctx,password,plen);
 uint64_t u[8],sum[8];
#ifdef V7_SPECIAL_U1
 hmac512_bip39_u1(ctx,u); // PBKDF2 U_1, specialized fixed BIP39 salt
 for(int j=0;j<8;j++)sum[j]=u[j];
#else
 const uint8_t salt[12]={'m','n','e','m','o','n','i','c',0,0,0,1};
 uint8_t first[64];
 hmac512_eval(ctx,salt,12,first); // Reference fixed-length HMAC U_1
 for(int j=0;j<8;j++){u[j]=load64(first+j*8);sum[j]=u[j];}
#endif
 for(int iter=1;iter<2048;iter++){
   hmac512_eval64_words(ctx,u,u); // in-place is safe: input copied to the local schedule first
   for(int j=0;j<8;j++)sum[j]^=u[j];
 }
 for(int j=0;j<8;j++)store64(out+j*8,sum[j]);
#endif
}
// V17 coarse-grain ILP2: independent HMAC states and alternating complete HMACs.
// This is a correctness-first dual-candidate path; it does not guarantee
// instruction-level interleaving inside SHA-512 compression rounds.
HD DI void pbkdf2_bip39_pair(const uint8_t* pA,int lenA,const uint8_t* pB,int lenB,uint8_t outA[64],uint8_t outB[64]){
 Hmac512 a,b; hmac512_init(a,pA,lenA); hmac512_init(b,pB,lenB);
 uint64_t uA[8],uB[8],sumA[8],sumB[8];
#ifdef V7_SPECIAL_U1
 hmac512_bip39_u1(a,uA);hmac512_bip39_u1(b,uB);
#else
 const uint8_t salt[12]={'m','n','e','m','o','n','i','c',0,0,0,1};
 uint8_t firstA[64],firstB[64];hmac512_eval(a,salt,12,firstA);hmac512_eval(b,salt,12,firstB);
 for(int j=0;j<8;j++){uA[j]=load64(firstA+8*j);uB[j]=load64(firstB+8*j);}
#endif
 for(int j=0;j<8;j++){sumA[j]=uA[j];sumB[j]=uB[j];}
 for(int iter=1;iter<2048;iter++){
  hmac512_eval64_words(a,uA,uA);
  hmac512_eval64_words(b,uB,uB);
  for(int j=0;j<8;j++){sumA[j]^=uA[j];sumB[j]^=uB[j];}
 }
 for(int j=0;j<8;j++){store64(outA+j*8,sumA[j]);store64(outB+j*8,sumB[j]);}
}
HD DI void slip10(const uint8_t bipseed[64],uint8_t privseed[32]){const uint8_t name[]={'e','d','2','5','5','1','9',' ','s','e','e','d'};uint8_t I[64];hmac512(name,12,bipseed,64,I);for(int j=0;j<3;j++){uint8_t msg[37];msg[0]=0;for(int i=0;i<32;i++)msg[1+i]=I[i];store32(msg+33,0x80000000U+(j==0?44:(j==1?607:0)));uint8_t next[64];hmac512(I+32,32,msg,37,next);for(int k=0;k<64;k++)I[k]=next[k];}for(int k=0;k<32;k++)privseed[k]=I[k];}
