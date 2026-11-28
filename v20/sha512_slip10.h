// V20.6: independent SLIP-0010/Ed25519 master+child derivation using V20 SHA512.
// No dependency on legacy hmac512 or legacy slip10 on this code path.
// WalletTg-specific derivation path is intentionally UNCHANGED:
// m/44'/607'/0' (three hardened indices).
#pragma once
#include "sha512_pbkdf2.h"
#if defined(__CUDACC__)
#define V206_HD __device__ __forceinline__
#define V206_NOINLINE __device__ __noinline__
#else
#define V206_HD inline
#define V206_NOINLINE inline
#endif
namespace v20 {
// Short HMAC messages only: lengths 37 or 64 (one padded SHA512 message block
// after the 128-byte HMAC pad). Use the same V20 compression as PBKDF2.
V206_HD void hmac_short(const Hmac &ctx,const uint8_t *msg,int len,uint8_t out[64]){
 uint64_t words[16];
 for(int i=0;i<16;i++)words[i]=0;
 for(int i=0;i<len;i++)words[i>>3] |= (uint64_t)msg[i] << (56-8*(i&7));
 words[len>>3] |= (uint64_t)0x80 << (56-8*(len&7));
 words[15]=(uint64_t)(128+len)*8;
 uint64_t inner_hash[8];
 for(int i=0;i<8;i++)inner_hash[i]=ctx.inner[i];
 compress_block(inner_hash,words);
 uint64_t outer_hash[8];
 for(int i=0;i<8;i++)outer_hash[i]=ctx.outer[i];
 compress64(outer_hash,inner_hash);
 for(int i=0;i<8;i++)store(out+8*i,outer_hash[i]);
}
V206_HD void hmac_one_short(const uint8_t *key,int keylen,const uint8_t *msg,int msglen,uint8_t out[64]){
 Hmac ctx;init(ctx,key,keylen);hmac_short(ctx,msg,msglen,out);
}
V206_HD void slip10_native_inline(const uint8_t bipseed[64],uint8_t privseed[32]){
 const uint8_t master_key[12]={'e','d','2','5','5','1','9',' ','s','e','e','d'};
 uint8_t key_chain[64];
 hmac_one_short(master_key,12,bipseed,64,key_chain);
 const uint32_t path[3]={0x8000002cU,0x8000025fU,0x80000000U};
 for(int j=0;j<3;j++){
  uint8_t msg[37];msg[0]=0;
  for(int i=0;i<32;i++)msg[1+i]=key_chain[i];
  msg[33]=(uint8_t)(path[j]>>24);
  msg[34]=(uint8_t)(path[j]>>16);
  msg[35]=(uint8_t)(path[j]>>8);
  msg[36]=(uint8_t)path[j];
  uint8_t next[64];hmac_one_short(key_chain+32,32,msg,37,next);
  for(int i=0;i<64;i++)key_chain[i]=next[i];
 }
 for(int i=0;i<32;i++)privseed[i]=key_chain[i];
}
V206_NOINLINE void slip10_native_noinline(const uint8_t bipseed[64],uint8_t privseed[32]){
 slip10_native_inline(bipseed,privseed);
}
} // namespace v20
#undef V206_HD
#undef V206_NOINLINE
