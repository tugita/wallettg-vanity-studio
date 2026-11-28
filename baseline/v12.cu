// WalletTg V12 -- GPU-only search with optional split Ed25519 and two CUDA streams;
// manages GPU, and forwards rare hits for independent @ton/core verification.
#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <chrono>
#include <string>
#include <vector>
#include <iostream>
#include <iomanip>
#include <stdexcept>
#include <algorithm>
#include <fstream>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
#else
#include <fstream>
#endif
#include "crypto_core.h"
#if defined(V20_ENGINE)
#include "v20/sha512_pbkdf2.h"
#if defined(V206_NATIVE_SLIP)
#include "v20/sha512_slip10.h"
#endif
// Temporary integration adapter: only PBKDF2 is V20-native in this milestone.
// The old crypto_core SHA operations remain for SLIP-0010 and Ed25519 until their replacement.
// Keep a callable reference before mapping V20's PBKDF2 entry point. This
// function is used only by deterministic GPU diagnostic vectors.
__device__ __noinline__ void v201_lb3_pbkdf2(const uint8_t *phrase,int len,uint8_t out[64]){
 ::pbkdf2_bip39(phrase,len,out);
}
#endif

#include "ed25519_core.h"
#include "ton_core.h"
#include "wallet_search_gui.h"
#include "bip39_wordlist.h"
// Route only the wallet derivation and standalone diagnostics through V20.
// Do not globally redefine the pbkdf2_bip39 token: it also appears in
// qualified calls such as v20::pbkdf2_bip39 in the differential probe.
// This makes the LB3 and V20 implementations independently callable.
#if defined(V20_ENGINE)
#define WT_SELECTED_PBKDF2(password, len, output) v20::pbkdf2_bip39((password), (len), (output))
#else
#define WT_SELECTED_PBKDF2(password, len, output) ::pbkdf2_bip39((password), (len), (output))
#endif
#define CK(x) do{cudaError_t _e=(x);if(_e!=cudaSuccess){fprintf(stderr,"CUDA ERROR %s:%d: %s (%d)\n",__FILE__,__LINE__,cudaGetErrorString(_e),(int)_e);return 1;}}while(0)

struct ArchiveRecord { uint8_t entropy[16]; uint8_t raw_hash[32]; };
static_assert(sizeof(ArchiveRecord)==48,"ArchiveRecord layout");
struct Hit { uint64_t index;uint8_t entropy[16];uint8_t pub[32];uint8_t addrhash[32];uint8_t bounce;int score;uint8_t kind;};

#if defined(V204_NOINLINE_MNEMONIC)
#define V204_MNEMONIC_ATTR __device__ __noinline__
#else
#define V204_MNEMONIC_ATTR __device__ __forceinline__
#endif
V204_MNEMONIC_ATTR void make_mnemonic(const uint8_t ent[16],uint8_t words[128],int &size){
 uint8_t checksum[32];sha256_short(ent,16,checksum);size=0;
 for(int wi=0;wi<12;wi++){
  int val=0;for(int bit=0;bit<11;bit++){int pos=wi*11+bit;int b=pos<128?((ent[pos/8]>>(7-(pos%8)))&1):((checksum[0]>>(7-(pos-128)))&1);val=(val<<1)|b;}
  if(wi)words[size++]=' ';
  int off=BIP39_OFFSETS[val];
  for(int j=0;BIP39_CHARS[off+j];j++)words[size++]=BIP39_CHARS[off+j];
 }
}

static std::string hexstr(const uint8_t*p,int n);

#if defined(V20_ENGINE)
// GPU-stage differential diagnostics: deliberately run the *same* mnemonic
// construction as derive_kernel with 64 CUDA lanes. Legacy PBKDF2 and new V20
// PBKDF2 execute in separate kernels to avoid benchmark interference.
struct V201Probe {
 uint8_t entropy[16];
 uint8_t phrase[128];
 int length;
 uint8_t bip39[64];
 uint8_t slip[32];
 uint8_t pub[32];
 uint8_t ipad_state[64];
 uint8_t opad_state[64];
 uint8_t u1[64];
 uint8_t u2[64];
 uint8_t u16[64];
};
template<bool Independent>
__global__ void v201_probe_kernel(V201Probe *out){
 const int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);
 if(i>=64)return;
 uint8_t ent[16];
 if(i==0){for(int j=0;j<16;j++)ent[j]=0;}
 else{
  uint8_t msg[24]={'W','T','G','-','V','4','-','T','E','S','T','-','D','A','T','A',0,0,0,0,0,0,0,0};
  const uint64_t k=(uint64_t)i;
  for(int j=0;j<8;j++)msg[16+j]=(uint8_t)(k>>(56-8*j));
  uint8_t digest[32];sha256_short(msg,24,digest);
  for(int j=0;j<16;j++)ent[j]=digest[j];
 }
 uint8_t phrase[128];int plen=0;make_mnemonic(ent,phrase,plen);
 uint8_t seed[64],priv[32],pub[32];
 if constexpr(Independent) v20::pbkdf2_bip39(phrase,plen,seed);
 else v201_lb3_pbkdf2(phrase,plen,seed);
 slip10(seed,priv);
 ed25519_pub(priv,pub);
 V201Probe &r=out[i];
 // GPU HMAC trace: check two precomputed pad states and U1/U2/U16.
 // This diagnostic is limited to public deterministic test vectors.
 uint64_t tr[8];
 if constexpr(Independent){
  v20::Hmac ctx;
  v20::init(ctx,phrase,plen);
  for(int j=0;j<8;j++){
   v20::store(r.ipad_state+j*8,ctx.inner[j]);
   v20::store(r.opad_state+j*8,ctx.outer[j]);
  }
  v20::hmac_u1(ctx,tr);
  for(int j=0;j<8;j++)v20::store(r.u1+j*8,tr[j]);
  v20::hmac_u64(ctx,tr,tr);
  for(int j=0;j<8;j++)v20::store(r.u2+j*8,tr[j]);
  for(int iteration=3;iteration<=16;iteration++)v20::hmac_u64(ctx,tr,tr);
  for(int j=0;j<8;j++)v20::store(r.u16+j*8,tr[j]);
 }else{
  Hmac512 ctx;
  hmac512_init(ctx,phrase,plen);
  for(int j=0;j<8;j++){
   store64(r.ipad_state+j*8,ctx.inner[j]);
   store64(r.opad_state+j*8,ctx.outer[j]);
  }
  hmac512_bip39_u1(ctx,tr);
  for(int j=0;j<8;j++)store64(r.u1+j*8,tr[j]);
  hmac512_eval64_words(ctx,tr,tr);
  for(int j=0;j<8;j++)store64(r.u2+j*8,tr[j]);
  for(int iteration=3;iteration<=16;iteration++)hmac512_eval64_words(ctx,tr,tr);
  for(int j=0;j<8;j++)store64(r.u16+j*8,tr[j]);
 }
 for(int j=0;j<16;j++)r.entropy[j]=ent[j];
 r.length=plen;
 for(int j=0;j<128;j++)r.phrase[j]=(j<plen)?phrase[j]:0;
 for(int j=0;j<64;j++)r.bip39[j]=seed[j];
 for(int j=0;j<32;j++){r.slip[j]=priv[j];r.pub[j]=pub[j];}
}
static bool v201_probe_selftest(){
 V201Probe *dev0=nullptr,*dev1=nullptr;
 if(cudaMalloc(&dev0,64*sizeof(V201Probe))!=cudaSuccess)return false;
 if(cudaMalloc(&dev1,64*sizeof(V201Probe))!=cudaSuccess){cudaFree(dev0);return false;}
 v201_probe_kernel<false><<<1,64>>>(dev0);
 if(cudaGetLastError()!=cudaSuccess){cudaFree(dev0);cudaFree(dev1);return false;}
 v201_probe_kernel<true><<<1,64>>>(dev1);
 if(cudaGetLastError()!=cudaSuccess){cudaFree(dev0);cudaFree(dev1);return false;}if(cudaDeviceSynchronize()!=cudaSuccess){cudaFree(dev0);cudaFree(dev1);return false;}
 std::vector<V201Probe> ref(64),test(64);
 if(cudaMemcpy(ref.data(),dev0,64*sizeof(V201Probe),cudaMemcpyDeviceToHost)!=cudaSuccess){cudaFree(dev0);cudaFree(dev1);return false;}
 if(cudaMemcpy(test.data(),dev1,64*sizeof(V201Probe),cudaMemcpyDeviceToHost)!=cudaSuccess){cudaFree(dev0);cudaFree(dev1);return false;}
 cudaFree(dev0);cudaFree(dev1);
 const std::string firstPhrase="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
 for(int i=0;i<64;i++){
  const V201Probe &a=ref[i],&b=test[i];
  auto mismatch=[&](const char *stage,const std::string &lhs,const std::string &rhs){
   std::cout<<"[V201_PROBE FAIL] index="<<i<<" stage="<<stage<<" LB3="<<lhs<<" V20="<<rhs<<"\n"<<std::flush;
   return false;
  };
  if(a.length!=b.length || memcmp(a.phrase,b.phrase,128))
   return mismatch("mnemonic",std::string((const char*)a.phrase,(size_t)std::max(0,std::min(128,a.length))),
                   std::string((const char*)b.phrase,(size_t)std::max(0,std::min(128,b.length))));
  if(i==0 && (a.length!=(int)firstPhrase.size() || memcmp(a.phrase,firstPhrase.data(),firstPhrase.size())))
   return mismatch("expected_mnemonic",firstPhrase,std::string((const char*)a.phrase,(size_t)std::max(0,std::min(128,a.length))));
  if(memcmp(a.entropy,b.entropy,16))return mismatch("entropy",hexstr(a.entropy,16),hexstr(b.entropy,16));
  if(memcmp(a.ipad_state,b.ipad_state,64))return mismatch("HMAC_IPAD",hexstr(a.ipad_state,64),hexstr(b.ipad_state,64));
  if(memcmp(a.opad_state,b.opad_state,64))return mismatch("HMAC_OPAD",hexstr(a.opad_state,64),hexstr(b.opad_state,64));
  if(memcmp(a.u1,b.u1,64))return mismatch("HMAC_U1",hexstr(a.u1,64),hexstr(b.u1,64));
  if(memcmp(a.u2,b.u2,64))return mismatch("HMAC_U2",hexstr(a.u2,64),hexstr(b.u2,64));
  if(memcmp(a.u16,b.u16,64))return mismatch("HMAC_U16",hexstr(a.u16,64),hexstr(b.u16,64));
  if(memcmp(a.bip39,b.bip39,64))return mismatch("PBKDF2_FINAL",hexstr(a.bip39,64),hexstr(b.bip39,64));
  if(memcmp(a.slip,b.slip,32))return mismatch("SLIP-0010",hexstr(a.slip,32),hexstr(b.slip,32));
  if(memcmp(a.pub,b.pub,32))return mismatch("Ed25519",hexstr(a.pub,32),hexstr(b.pub,32));
 }
 std::cout<<"[V201_PROBE PASSED] 64-lane mnemonic/HMAC-pads/U1/U2/U16/PBKDF2/SLIP10/Ed25519 equivalence\n"<<std::flush;
 return true;
}
#endif

#ifdef V192_WARP2_PBKDF2
#include "warp2_pbkdf2.cuh"
#endif

#if defined(V204_NOINLINE_SLIP)
// Production-only function boundary; cryptography stays in the verified SLIP10 implementation.
__device__ __noinline__ void v204_slip_noinline(const uint8_t bipseed[64],uint8_t privseed[32]){
 ::slip10(bipseed,privseed);
}
#endif

// V17.3: cap registers ONLY for the named kernel. CUDA 13.4 __maxnreg__.
// Never combine __maxnreg__ and __launch_bounds__ on the same function.
#ifndef V173_SOLO_REG_ATTR
#define V173_SOLO_REG_ATTR
#endif
#ifndef V173_ILP2_REG_ATTR
#define V173_ILP2_REG_ATTR
#endif

#if defined(V8_DERIVE_LB5)
#define V8_DERIVE_BOUND __launch_bounds__(128,5)
#elif defined(V8_DERIVE_LB6)
#define V8_DERIVE_BOUND __launch_bounds__(128,6)
#else
#define V8_DERIVE_BOUND
#endif
__global__ V8_DERIVE_BOUND V173_SOLO_REG_ATTR void derive_kernel(const uint8_t *master,uint64_t first,uint8_t *entropy_out,uint8_t *seed_out,int n,int deterministic){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 uint8_t ent[16];
 if(deterministic){
   // Eight PUBLIC test vectors: BIP39 zero entropy + seven SHA256-derived entropies.
   // Unlike production output, these deterministic test keys must NEVER hold funds.
   uint64_t k=first+(uint64_t)i;
   if(k==0){for(int j=0;j<16;j++)ent[j]=0;}
   else{
     uint8_t msg[24]={'W','T','G','-','V','4','-','T','E','S','T','-','D','A','T','A',0,0,0,0,0,0,0,0};
     for(int j=0;j<8;j++)msg[16+j]=(uint8_t)(k>>(56-8*j));
     uint8_t digest[32];sha256_short(msg,24,digest);
     for(int j=0;j<16;j++)ent[j]=digest[j];
   }
 }
 else {
   uint8_t msg[16]={'W','T','G','-','V','3','-','1',0,0,0,0,0,0,0,0};
   uint64_t k=first+(uint64_t)i;for(int j=0;j<8;j++)msg[8+j]=(uint8_t)(k>>(j*8));
   uint8_t derived[64];hmac512(master,32,msg,16,derived);for(int j=0;j<16;j++)ent[j]=derived[j];
 }
 uint8_t phrase[128];int plen;make_mnemonic(ent,phrase,plen);
 uint8_t bseed[64],priv[32];WT_SELECTED_PBKDF2(phrase,plen,bseed);
#if defined(V206_NATIVE_SLIP) && defined(V206_SLIP_NOINLINE)
 v20::slip10_native_noinline(bseed,priv);
#elif defined(V206_NATIVE_SLIP)
 v20::slip10_native_inline(bseed,priv);
#elif defined(V204_NOINLINE_SLIP)
 v204_slip_noinline(bseed,priv);
#elif defined(V205_SEED_COPY)
 // Experimental: force a distinct 64-byte local source before inline SLIP-0010.
 // Compiler is free to eliminate this copy. It is not a cryptographic change.
 uint8_t seed_copy[64];
 #pragma unroll
 for(int j=0;j<64;j++)seed_copy[j]=bseed[j];
 ::slip10(seed_copy,priv);
#elif defined(V205_BOUNDARY_BARRIER)
 // Experimental CUDA inline assembly compiler memory barrier. This is NOT
 // a device-wide synchronization or proof of correctness; GPU KAT required.
 asm volatile ("" : : : "memory");
 ::slip10(bseed,priv);
#else
 slip10(bseed,priv);
#endif
 for(int j=0;j<16;j++)entropy_out[(size_t)i*16+j]=ent[j];
 for(int j=0;j<32;j++)seed_out[(size_t)i*32+j]=priv[j];
}
#if defined(V20_ENGINE)
// A diagnostic that uses the ACTUAL production derive_kernel, rather than only
// reproducing its operations in a standalone probe. 64 public deterministic
// vectors are checked against the LB3 stage-by-stage probe kernel.
static bool v202_derive_output_selftest(){
 constexpr int n=64;
 V201Probe *dRef=nullptr;
 uint8_t *dEnt=nullptr,*dPriv=nullptr,*dMaster=nullptr;
 auto cleanup=[&](){
  if(dRef)cudaFree(dRef);
  if(dEnt)cudaFree(dEnt);
  if(dPriv)cudaFree(dPriv);
  if(dMaster)cudaFree(dMaster);
 };
 auto checked=[&](cudaError_t rc,const char*stage){
  if(rc==cudaSuccess)return true;
  std::cout<<"[V203_CUDA FAIL] stage="<<stage
           <<" code="<<(int)rc<<" message="<<cudaGetErrorString(rc)<<"\n"<<std::flush;
  return false;
 };
 size_t stack=0;
 if(checked(cudaDeviceGetLimit(&stack,cudaLimitStackSize),"cudaDeviceGetLimit"))
  std::cout<<"[V203_CUDA INFO] cudaLimitStackSize="<<stack<<" bytes\n"<<std::flush;
 cudaFuncAttributes attributes{};
 if(checked(cudaFuncGetAttributes(&attributes,derive_kernel),"cudaFuncGetAttributes"))
  std::cout<<"[V203_CUDA INFO] derive registers="<<attributes.numRegs
           <<" localSizeBytes="<<attributes.localSizeBytes<<"\n"<<std::flush;
 if(!checked(cudaMalloc(&dRef,n*sizeof(V201Probe)),"cudaMalloc(dRef)")){cleanup();return false;}
 if(!checked(cudaMalloc(&dEnt,n*16),"cudaMalloc(dEnt)")){cleanup();return false;}
 if(!checked(cudaMalloc(&dPriv,n*32),"cudaMalloc(dPriv)")){cleanup();return false;}
 if(!checked(cudaMalloc(&dMaster,32),"cudaMalloc(dMaster)")){cleanup();return false;}
 if(!checked(cudaMemset(dMaster,0,32),"cudaMemset(dMaster)")){cleanup();return false;}
 v201_probe_kernel<false><<<1,n>>>(dRef);
 if(!checked(cudaGetLastError(),"launch LB3 reference probe")){cleanup();return false;}
 if(!checked(cudaDeviceSynchronize(),"sync LB3 reference probe")){cleanup();return false;}
 derive_kernel<<<1,n>>>(dMaster,0,dEnt,dPriv,n,1);
 if(!checked(cudaGetLastError(),"launch production derive")){cleanup();return false;}
 if(!checked(cudaDeviceSynchronize(),"sync production derive")){cleanup();return false;}
 std::vector<V201Probe> ref(n);
 std::vector<uint8_t> entropy(n*16),private_key(n*32);
 if(!checked(cudaMemcpy(ref.data(),dRef,n*sizeof(V201Probe),cudaMemcpyDeviceToHost),"copy reference")){cleanup();return false;}
 if(!checked(cudaMemcpy(entropy.data(),dEnt,n*16,cudaMemcpyDeviceToHost),"copy entropy")){cleanup();return false;}
 if(!checked(cudaMemcpy(private_key.data(),dPriv,n*32,cudaMemcpyDeviceToHost),"copy private key")){cleanup();return false;}
 cleanup();
 for(int i=0;i<n;i++){
  if(memcmp(entropy.data()+i*16,ref[i].entropy,16)){
   std::cout<<"[V202_DERIVE FAIL] index="<<i<<" stage=ENTROPY expected="
            <<hexstr(ref[i].entropy,16)<<" got="<<hexstr(entropy.data()+i*16,16)<<"\n"<<std::flush;
   return false;
  }
  if(memcmp(private_key.data()+i*32,ref[i].slip,32)){
   std::cout<<"[V202_DERIVE FAIL] index="<<i<<" stage=SLIP10_PRIV expected="
            <<hexstr(ref[i].slip,32)<<" got="<<hexstr(private_key.data()+i*32,32)<<"\n"<<std::flush;
   return false;
  }
 }
 std::cout<<"[V202_DERIVE PASSED] production derive_kernel output matches LB3 for 64 deterministic candidates\n"<<std::flush;
 return true;
}
#endif

#ifdef V170_ILP2
// One CUDA thread processes two independent entropy/mnemonic/HMAC chains.
// Preserve deterministic test vectors by using original kernel for --selftest.
__global__ V173_ILP2_REG_ATTR void derive_ilp2_kernel(const uint8_t *master,uint64_t first,uint8_t *entropy_out,uint8_t *seed_out,int n,int deterministic){
 int i=(int)((blockIdx.x*blockDim.x+threadIdx.x)*2);if(i>=n)return;
 uint8_t entA[16],entB[16];
 if(deterministic){
  uint64_t k=first+(uint64_t)i;
  for(int lane=0;lane<2;lane++){
   if(i+lane>=n)break;
   uint8_t *ent=(lane==0)?entA:entB;
   if(k==0){for(int j=0;j<16;j++)ent[j]=0;}
   else{
    uint8_t msg[24]={'W','T','G','-','V','4','-','T','E','S','T','-','D','A','T','A',0,0,0,0,0,0,0,0};
    for(int j=0;j<8;j++)msg[16+j]=(uint8_t)(k>>(56-8*j));
    uint8_t digest[32];sha256_short(msg,24,digest);
    for(int j=0;j<16;j++)ent[j]=digest[j];
   }
   k++;
  }
 }else{
  uint8_t msg[16]={'W','T','G','-','V','3','-','1',0,0,0,0,0,0,0,0};
  uint64_t k=first+(uint64_t)i;
  for(int j=0;j<8;j++)msg[8+j]=(uint8_t)(k>>(j*8));
  uint8_t derivedA[64];hmac512(master,32,msg,16,derivedA);
  for(int j=0;j<16;j++)entA[j]=derivedA[j];
  if(i+1<n){
   k++;
   for(int j=0;j<8;j++)msg[8+j]=(uint8_t)(k>>(j*8));
   uint8_t derivedB[64];hmac512(master,32,msg,16,derivedB);
   for(int j=0;j<16;j++)entB[j]=derivedB[j];
  }
 }
 if(i+1<n){
  uint8_t phraseA[128],phraseB[128];int plenA,plenB;
  make_mnemonic(entA,phraseA,plenA);make_mnemonic(entB,phraseB,plenB);
  uint8_t bseedA[64],bseedB[64],privA[32],privB[32];
  pbkdf2_bip39_pair(phraseA,plenA,phraseB,plenB,bseedA,bseedB);
  slip10(bseedA,privA);slip10(bseedB,privB);
  for(int j=0;j<16;j++){entropy_out[(size_t)i*16+j]=entA[j];entropy_out[(size_t)(i+1)*16+j]=entB[j];}
  for(int j=0;j<32;j++){seed_out[(size_t)i*32+j]=privA[j];seed_out[(size_t)(i+1)*32+j]=privB[j];}
 }else{
  uint8_t phraseA[128];int plenA;make_mnemonic(entA,phraseA,plenA);
  uint8_t bseedA[64],privA[32];WT_SELECTED_PBKDF2(phraseA,plenA,bseedA);slip10(bseedA,privA);
  for(int j=0;j<16;j++)entropy_out[(size_t)i*16+j]=entA[j];
  for(int j=0;j<32;j++)seed_out[(size_t)i*32+j]=privA[j];
 }
}
#endif
#if defined(V10_ED_LB3)
#define V10_ED_BOUND __launch_bounds__(128,3)
#elif defined(V10_ED_LB4)
#define V10_ED_BOUND __launch_bounds__(128,4)
#else
#define V10_ED_BOUND
#endif
__global__ V10_ED_BOUND void ed_kernel(const uint8_t *seeds,uint8_t *pubs,int n){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 uint8_t pub[32];ed25519_pub(seeds+(size_t)i*32,pub);
 for(int j=0;j<32;j++)pubs[(size_t)i*32+j]=pub[j];
}
__global__ void wallet_kernel(const uint8_t *ents,const uint8_t *pubs,const uint8_t *codehash,uint16_t depth,
 const uint8_t *suffix,int suflen,int n,Hit *found,int *found_count,int maxhits,unsigned long long *partial,int format,ArchiveRecord *archive,WTSearchConfig cfg,int *best_score){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 const uint8_t *pub=pubs+(size_t)i*32;
 uint8_t hash[32];ton_state_hash(pub,codehash,depth,hash);
 if(archive){for(int j=0;j<16;j++)archive[i].entropy[j]=ents[(size_t)i*16+j];for(int j=0;j<32;j++)archive[i].raw_hash[j]=hash[j];}
 for(int bounce=0;bounce<2;bounce++){
  if((format==1 && bounce==0)||(format==2 && bounce==1))continue; // 1 EQ; 2 UQ; 3 BOTH
  uint8_t matched=0;int score=0,kind=0;
  if(cfg.mode==0){
   int ok=ton_suffix_match(hash,suffix,suflen,bounce,&matched);
   if(matched>=(suflen<3?suflen:3))atomicAdd(partial,1ULL);
   kind=ok?1:0;score=matched;
  }else{
   char chars[49];wt_address_chars(hash,bounce,chars);
   kind=wt_evaluate(chars,cfg,best_score,score);
   if(kind==2)atomicAdd(partial,1ULL);
  }
  if(kind){int idx=atomicAdd(found_count,1);if(idx<maxhits){Hit &h=found[idx];h.index=i;h.bounce=(uint8_t)bounce;h.score=score;h.kind=(uint8_t)kind;for(int j=0;j<16;j++)h.entropy[j]=ents[(size_t)i*16+j];for(int j=0;j<32;j++){h.pub[j]=pub[j];h.addrhash[j]=hash[j];}}}
 }
}
// Split Ed25519 into independent SHA-512/clamp and curve multiplication kernels.
// The kernels share the same deterministic reference implementation and input data.
__global__ void ed_hash_kernel(const uint8_t *seeds,uint8_t *scalars,int n){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 uint8_t s[32];ed25519_clamp_seed(seeds+(size_t)i*32,s);
 for(int j=0;j<32;j++)scalars[(size_t)i*32+j]=s[j];
}
__global__ V10_ED_BOUND void ed_group_kernel(const uint8_t *scalars,uint8_t *pubs,int n){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 uint8_t p[32];ed25519_from_clamped_scalar(scalars+(size_t)i*32,p);
 for(int j=0;j<32;j++)pubs[(size_t)i*32+j]=p[j];
}
// Public-data research microbenchmark: scalar SHA512("abc") versus 16-lane
// warp-cooperative 16-word schedule. This is NOT used for real key generation.
// Duplicated 8-word chaining state in all 16 lanes is intentionally expensive:
// measurement decides if distributing message words helps on the actual GPU.
__device__ __forceinline__ uint64_t shfl64(uint64_t value,int source){
 unsigned lo=__shfl_sync(0xffffffffU,(unsigned)value,source);
 unsigned hi=__shfl_sync(0xffffffffU,(unsigned)(value>>32),source);
 return ((uint64_t)hi<<32)|lo;
}
__global__ void scalar_sha512_bench(uint8_t*out,int groups){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=groups)return;
 const uint8_t abc[3]={'a','b','c'};
 sha512_short(abc,3,out+(size_t)i*64);
}
__global__ void warp_sha512_bench(uint8_t*out,int groups){
 int id=(int)((blockIdx.x*blockDim.x+threadIdx.x)>>4);
 int lane=(int)(threadIdx.x&15);
 int base=(int)(threadIdx.x&16);
 uint64_t local=(lane==0?0x6162638000000000ULL:(lane==15?24ULL:0ULL));
 uint64_t h[8];state512(h);
 uint64_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
 for(int t=0;t<80;t++){
  uint64_t wt;
  if(t<16)wt=shfl64(local,base+t);
  else{
   const uint64_t x=shfl64(local,base+((t-15)&15));
   const uint64_t y=shfl64(local,base+((t-2)&15));
   const uint64_t z=shfl64(local,base+((t-7)&15));
   const uint64_t old=shfl64(local,base+(t&15));
   wt=old+(ror64(x,1)^ror64(x,8)^(x>>7))+z+(ror64(y,19)^ror64(y,61)^(y>>6));
   if(lane==(t&15))local=wt;
  }
  uint64_t t1=hh+(ror64(e,14)^ror64(e,18)^ror64(e,41))+((e&f)^(~e&g))+SHA512K[t]+wt;
  uint64_t t2=(ror64(a,28)^ror64(a,34)^ror64(a,39))+((a&b)^(a&c)^(b&c));
  hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
 }
 if(lane==0 && id<groups){
  uint64_t v[8]={h[0]+a,h[1]+b,h[2]+c,h[3]+d,h[4]+e,h[5]+f,h[6]+g,h[7]+hh};
  for(int j=0;j<8;j++)store64(out+(size_t)id*64+8*j,v[j]);
 }
}
// Stage-by-stage CUDA cryptography check using PUBLIC BIP39 test material.
// Output: SHA512(abc) 64B | BIP39 seed 64B | SLIP10 private 32B | Ed25519 public 32B.
__global__ void crypto_diagnostic_kernel(uint8_t*out){
 if(blockIdx.x||threadIdx.x)return;
 const uint8_t abc[3]={'a','b','c'};
 sha512_short(abc,3,out);
 const char mnemonic[]="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
 uint8_t seed[64],priv[32],pub[32];
 WT_SELECTED_PBKDF2((const uint8_t*)mnemonic,(int)(sizeof(mnemonic)-1),seed);
 for(int j=0;j<64;j++)out[64+j]=seed[j];
 slip10(seed,priv);
 for(int j=0;j<32;j++)out[128+j]=priv[j];
 ed25519_pub(priv,pub);
 for(int j=0;j<32;j++)out[160+j]=pub[j];
}
__global__ void selftest_hash_kernel(const uint8_t*pub,const uint8_t*ch,uint16_t depth,uint8_t*out){
 if(blockIdx.x==0&&threadIdx.x==0)ton_state_hash(pub,ch,depth,out);
}
static bool secure_random(uint8_t*out,int n){
#ifdef _WIN32
 return BCryptGenRandom(nullptr,(PUCHAR)out,(ULONG)n,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0;
#else
 std::ifstream f("/dev/urandom",std::ios::binary);return (bool)f.read((char*)out,n);
#endif
}
static bool unhex(const std::string&s,uint8_t*out,int n){
 if(s.size()!=(size_t)n*2)return false;
 for(int i=0;i<n;i++){
  auto hd=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};
  int a=hd(s[i*2]),b=hd(s[i*2+1]);if(a<0||b<0)return false;
  out[i]=(uint8_t)((a<<4)|b);
 }return true;
}
static std::string hexstr(const uint8_t*p,int n){
 static const char a[]="0123456789abcdef";std::string s;
 for(int i=0;i<n;i++){s+=a[p[i]>>4];s+=a[p[i]&15];}return s;
}
static void checkCuda(cudaError_t e,const char*what){
 if(e!=cudaSuccess)throw std::runtime_error(std::string(what)+": "+cudaGetErrorString(e));
}
#define VCK(cmd) checkCuda((cmd),#cmd)
static double delta_ms(cudaEvent_t a,cudaEvent_t b){float ms=0;VCK(cudaEventElapsedTime(&ms,a,b));return (double)ms;}
static int microbench_sha(int groups){
 // With two 16-lane groups/warp, kernel participation must be a full warp.
 cudaDeviceProp prop{};VCK(cudaGetDeviceProperties(&prop,0));
 std::cout<<"[SHA_MICRO] groups="<<groups<<" device="<<prop.name<<" (public SHA512 abc, no secrets)\n";
 uint8_t *dscalar=nullptr,*dwarp=nullptr;
 VCK(cudaMalloc(&dscalar,(size_t)groups*64));VCK(cudaMalloc(&dwarp,(size_t)groups*64));
 cudaEvent_t a,b;VCK(cudaEventCreate(&a));VCK(cudaEventCreate(&b));
 const int threads=128,warpgroups=threads/16;
 scalar_sha512_bench<<<(groups+threads-1)/threads,threads>>>(dscalar,groups);
 warp_sha512_bench<<<(groups+warpgroups-1)/warpgroups,threads>>>(dwarp,groups);
 VCK(cudaGetLastError());VCK(cudaDeviceSynchronize());
 std::vector<uint8_t> sc((size_t)groups*64),wp((size_t)groups*64);
 VCK(cudaMemcpy(sc.data(),dscalar,sc.size(),cudaMemcpyDeviceToHost));
 VCK(cudaMemcpy(wp.data(),dwarp,wp.size(),cudaMemcpyDeviceToHost));
 const std::string known="ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
 for(int i=0;i<groups;i++){
  if(memcmp(sc.data()+(size_t)i*64,wp.data()+(size_t)i*64,64)!=0 ||
     hexstr(sc.data()+(size_t)i*64,64)!=known){
   fprintf(stderr,"[SHA_MICRO FAILED] mismatch group=%d\n",i);return 3;
  }
 }
 std::cout<<"[SHA_MICRO PASSED] all "<<groups<<" scalar/warp SHA-512 digests match RFC SHA512(abc)\n";
 for(int mode=0;mode<2;mode++){
  double totals=0;
  for(int r=0;r<4;r++){
   VCK(cudaEventRecord(a));
   if(mode==0)scalar_sha512_bench<<<(groups+threads-1)/threads,threads>>>(dscalar,groups);
   else warp_sha512_bench<<<(groups+warpgroups-1)/warpgroups,threads>>>(dwarp,groups);
   VCK(cudaGetLastError());VCK(cudaEventRecord(b));VCK(cudaEventSynchronize(b));
   if(r>0)totals+=delta_ms(a,b);
  }
  double ms=totals/3;
  std::cout<<"[SHA_MICRO RESULT] method="<<(mode?"warp16":"scalar")
   <<" milliseconds="<<ms<<" hashes_per_s="<<groups/(ms/1000.0)<<"\n";
 }
 VCK(cudaEventDestroy(a));VCK(cudaEventDestroy(b));
 VCK(cudaFree(dscalar));VCK(cudaFree(dwarp));
 return 0;
}
struct Counters{int found;unsigned long long partial;};
struct Slot{
 cudaStream_t stream{};
 cudaEvent_t events[4]{},ready{};
 uint8_t *ents=nullptr,*priv=nullptr,*scalar=nullptr,*pub=nullptr;
#ifdef V192_WARP2_PBKDF2
 V192Prepared* warpPrep=nullptr;
#endif
 ArchiveRecord *archive=nullptr,*archiveHost=nullptr;
 Hit*hits=nullptr;int*count=nullptr;unsigned long long*partial=nullptr;
 Counters*host=nullptr;uint64_t first=0;int n=0;bool active=false;
};
static void help(){
 fprintf(stderr,"Usage: v12.exe --codehash HEX64 --depth 0 --suffix TUGITA --format UQ --keys 1000000 --batch 65536 --block 128 --streams 1|2 --ed-mode fused|split [--selftest --selftest-count 64] [--stop-first] [--archive-file PATH]\n");
 fprintf(stderr,"       v12.exe --microbench-sha512 --microbench-items 8192\n");
}
int main(int argc,char**argv){
 try {
 std::string code,pattern="TUGITA",format_s="UQ",edmode="fused";
 int depth=0,batch=65536,block=128,logEvery=32,streams=1,microItems=8192,selftestCount=8;
 WTSearchConfig search{};std::string searchMode="legacy",searchPosition="suffix",searchCase="strict",metricName="digits",searchPattern="";
 uint64_t keys=10000;bool selftest=false,stopFirst=false,micro=false;std::string archivePath;
 for(int i=1;i<argc;i++){
  std::string arg=argv[i];
  if(arg=="--selftest")selftest=true;
  else if(arg=="--stop-first")stopFirst=true;
  else if(arg=="--microbench-sha512")micro=true;
  else if(i+1<argc){
   std::string val=argv[++i];
   if(arg=="--codehash")code=val;
   else if(arg=="--depth")depth=atoi(val.c_str());
   else if(arg=="--suffix")pattern=val;
   else if(arg=="--search-mode")searchMode=val;
   else if(arg=="--pattern")searchPattern=val;
   else if(arg=="--position")searchPosition=val;
   else if(arg=="--case")searchCase=val;
   else if(arg=="--near-min")search.near_min=atoi(val.c_str());
   else if(arg=="--metric")metricName=val;
   else if(arg=="--minimum")search.minimum=atoi(val.c_str());
   else if(arg=="--format")format_s=val;
   else if(arg=="--ed-mode")edmode=val;
   else if(arg=="--keys")keys=strtoull(val.c_str(),nullptr,10);
   else if(arg=="--batch")batch=atoi(val.c_str());
   else if(arg=="--block")block=atoi(val.c_str());
   else if(arg=="--log-every")logEvery=atoi(val.c_str());
   else if(arg=="--streams")streams=atoi(val.c_str());
   else if(arg=="--microbench-items")microItems=atoi(val.c_str());
   else if(arg=="--archive-file")archivePath=val;
   else if(arg=="--selftest-count")selftestCount=atoi(val.c_str());
   else {help();return 2;}
  }else{help();return 2;}
 }
 if(micro){
  if(microItems<2||microItems>1048576){help();return 2;}
  return microbench_sha(microItems);
 }
 if(searchMode=="legacy")search.mode=0;
 else if(searchMode=="pattern")search.mode=1;
 else if(searchMode=="metric")search.mode=2;
 else if(searchMode=="mask")search.mode=3;
 else if(searchMode=="char")search.mode=4;
 else {fprintf(stderr,"[ERROR] unknown search mode\n");return 2;}
 if(searchPosition=="suffix")search.position=0;
 else if(searchPosition=="prefix")search.position=1;
 else if(searchPosition=="any")search.position=2;
 else {fprintf(stderr,"[ERROR] invalid position\n");return 2;}
 if(searchCase=="strict"||searchCase=="upper"||searchCase=="lower")search.fold=0;
 else if(searchCase=="insensitive")search.fold=1;
 else {fprintf(stderr,"[ERROR] invalid case\n");return 2;}
 const char* metricNames[]={"digits","lower","upper","symbols","repeated","run","letters","same_letters","same_digits","same_symbols",
 "dashes","underscores","digit_run","upper_run","lower_run","dash_run","underscore_run",
 "unique","adjacent_pairs","case_alternations","digit_letter_alternations","letter_run","symbol_run",
 "symbol_pairs","same_letters_fold","unique_digits"};
 search.metric=-1;
 for(int i=0;i<26;i++)if(metricName==metricNames[i])search.metric=i;
 if(search.metric<0||search.minimum<0||search.minimum>46) {fprintf(stderr,"[ERROR] invalid metric or minimum\n");return 2;}
 if(search.mode==1||search.mode==3||search.mode==4){
  if(searchPattern.empty())searchPattern=pattern;
  if((search.mode==4 && searchPattern.size()!=1) || searchPattern.empty()||searchPattern.size()>12||search.near_min<0||search.near_min>(int)searchPattern.size()) {
   fprintf(stderr,"[ERROR] invalid search pattern/near-min\n");return 2;
  }
  const std::string abc=search.mode==3?"Aa9-_?":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  int required=0;
  for(size_t i=0;i<searchPattern.size();i++){
   char c=searchPattern[i];if(abc.find(c)==std::string::npos){fprintf(stderr,"[ERROR] invalid search pattern or mask\n");return 2;}
   if(search.mode==3&&c!='?')required++;
   if((search.mode==1||search.mode==4)&&searchCase=="upper"&&c>='a'&&c<='z')c-=32;
   if((search.mode==1||search.mode==4)&&searchCase=="lower"&&c>='A'&&c<='Z')c+=32;
   search.pattern[i]=c;
  }
  search.length=(int)searchPattern.size();
  if(search.mode==3 && (required<1 || search.near_min>required)){fprintf(stderr,"[ERROR] invalid mask or similar threshold\n");return 2;}
 }
 const std::string alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
 if(code.size()!=64||pattern.empty()||pattern.size()>12||depth<0||depth>65535||batch<1||batch>65536||
    !(block==64||block==128||block==256)||logEvery<1||(streams!=1&&streams!=2)||
    (edmode!="split"&&edmode!="fused")||(selftestCount<8||selftestCount>256)||(!selftest&&keys<1)){
  help();return 2;
 }
#if defined(V8_DERIVE_LB5) || defined(V8_DERIVE_LB6) || defined(V10_ED_LB3) || defined(V10_ED_LB4)
 if(block != 128){fprintf(stderr,"[ERROR] --block must be 128 for this launch-bounds build\n");return 2;}
#endif
 uint8_t codehash[32],target[12];
 if(!unhex(code,codehash,32)){help();return 2;}
 for(size_t i=0;i<pattern.size();i++){
  size_t k=alphabet.find(pattern[i]);if(k==std::string::npos){help();return 2;}
  target[i]=(uint8_t)k;
 }
 int format=format_s=="UQ"?2:format_s=="EQ"?1:format_s=="BOTH"?3:0;
 if(!format){help();return 2;}
 if(selftest){keys=(uint64_t)selftestCount;batch=selftestCount;streams=1;stopFirst=false;archivePath.clear();}
 std::ofstream archiveStream;
 if(!archivePath.empty()){archiveStream.open(archivePath,std::ios::binary|std::ios::out|std::ios::trunc);if(!archiveStream)throw std::runtime_error("Archive open failed");}
 uint8_t master[32];if(!secure_random(master,32))throw std::runtime_error("CSPRNG failed");
 uint8_t *dmaster=nullptr,*dcode=nullptr,*dsuffix=nullptr,*dtesthash=nullptr;int *dbest=nullptr;
 VCK(cudaMalloc(&dmaster,32));VCK(cudaMalloc(&dcode,32));
 VCK(cudaMalloc(&dbest,sizeof(int)));VCK(cudaMemset(dbest,0,sizeof(int)));
 VCK(cudaMalloc(&dsuffix,pattern.size()));VCK(cudaMalloc(&dtesthash,32));
 VCK(cudaMemcpy(dmaster,master,32,cudaMemcpyHostToDevice));
 memset(master,0,sizeof(master));
 VCK(cudaMemcpy(dcode,codehash,32,cudaMemcpyHostToDevice));
 VCK(cudaMemcpy(dsuffix,target,pattern.size(),cudaMemcpyHostToDevice));
 cudaDeviceProp prop{};VCK(cudaGetDeviceProperties(&prop,0));
 int od=0,oe=0,ot=0;
 #ifdef V170_ILP2
 VCK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&od,derive_ilp2_kernel,block,0));
#else
 VCK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&od,derive_kernel,block,0));
#endif
 VCK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&oe,edmode=="split"?(const void*)ed_group_kernel:(const void*)ed_kernel,block,0));
 VCK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&ot,wallet_kernel,block,0));
 std::cout<<"[GPU] name="<<prop.name<<" SMs="<<prop.multiProcessorCount
  <<" occupancy_blocks_SM="<<od<<"/"<<oe<<"/"<<ot
  <<" block="<<block<<" batch="<<batch<<" streams="<<streams<<" ed_mode="<<edmode<<"\n"<<std::flush;
 if(selftest){
  uint8_t*dDiag=nullptr;VCK(cudaMalloc(&dDiag,192));
  crypto_diagnostic_kernel<<<1,1>>>(dDiag);
  VCK(cudaGetLastError());VCK(cudaDeviceSynchronize());
  uint8_t diag[192];VCK(cudaMemcpy(diag,dDiag,192,cudaMemcpyDeviceToHost));VCK(cudaFree(dDiag));
  std::cout<<"[GPU_DIAG] sha512="<<hexstr(diag,64)
   <<" bip39="<<hexstr(diag+64,64)<<" slip10="<<hexstr(diag+128,32)
   <<" ed25519="<<hexstr(diag+160,32)<<"\n"<<std::flush;
#if defined(V20_ENGINE)
  if(!v201_probe_selftest()){
   fprintf(stderr,"[FAIL] V20 stage-by-stage GPU probe; benchmark is disabled.\n");
   return 5;
  }
  if(!v202_derive_output_selftest()){
   fprintf(stderr,"[FAIL] V20.2 production derive_kernel GPU outputs disagree with LB3; benchmark is disabled.\n");
   return 5;
  }
#endif
 }
 constexpr int HITCAP=65536;
 Slot slot[2];
 for(int i=0;i<streams;i++){
  Slot&x=slot[i];
  VCK(cudaStreamCreateWithFlags(&x.stream,cudaStreamNonBlocking));
  for(int e=0;e<4;e++)VCK(cudaEventCreate(&x.events[e]));
  VCK(cudaEventCreate(&x.ready));
  VCK(cudaMalloc(&x.ents,(size_t)batch*16));
  VCK(cudaMalloc(&x.priv,(size_t)batch*32));
#ifdef V192_WARP2_PBKDF2
  VCK(cudaMalloc((void**)&x.warpPrep,(size_t)batch*sizeof(V192Prepared)));
#endif
  VCK(cudaMalloc(&x.scalar,(size_t)batch*32));
  VCK(cudaMalloc(&x.pub,(size_t)batch*32));
  if(!archivePath.empty()){VCK(cudaMalloc(&x.archive,(size_t)batch*sizeof(ArchiveRecord)));VCK(cudaMallocHost(&x.archiveHost,(size_t)batch*sizeof(ArchiveRecord)));}
  VCK(cudaMalloc(&x.hits,(size_t)HITCAP*sizeof(Hit)));
  VCK(cudaMalloc(&x.count,sizeof(int)));
  VCK(cudaMalloc(&x.partial,sizeof(unsigned long long)));
  VCK(cudaMallocHost(&x.host,sizeof(Counters)));
 }
 auto enqueue=[&](Slot&x,uint64_t first,int n){
  x.first=first;x.n=n;x.active=true;
  VCK(cudaMemsetAsync(x.count,0,sizeof(int),x.stream));
  VCK(cudaMemsetAsync(x.partial,0,sizeof(unsigned long long),x.stream));
  VCK(cudaEventRecord(x.events[0],x.stream));
#ifdef V192_WARP2_PBKDF2
  derive_prepare_warp2_kernel<<<(n+block-1)/block,block,0,x.stream>>>(dmaster,first,x.ents,x.warpPrep,n,selftest?1:0);
  VCK(cudaGetLastError());
  derive_finish_warp2_kernel<<<(2*n+block-1)/block,block,0,x.stream>>>(x.warpPrep,x.priv,n);
#elif defined(V170_ILP2)
  derive_ilp2_kernel<<<(n+2*block-1)/(2*block),block,0,x.stream>>>(dmaster,first,x.ents,x.priv,n,selftest?1:0);
#else
  derive_kernel<<<(n+block-1)/block,block,0,x.stream>>>(dmaster,first,x.ents,x.priv,n,selftest?1:0);
#endif
  VCK(cudaGetLastError());VCK(cudaEventRecord(x.events[1],x.stream));
  if(edmode=="fused"){
   ed_kernel<<<(n+block-1)/block,block,0,x.stream>>>(x.priv,x.pub,n);
   VCK(cudaGetLastError());
  }else{
   ed_hash_kernel<<<(n+block-1)/block,block,0,x.stream>>>(x.priv,x.scalar,n);
   VCK(cudaGetLastError());
   ed_group_kernel<<<(n+block-1)/block,block,0,x.stream>>>(x.scalar,x.pub,n);
   VCK(cudaGetLastError());
  }
  VCK(cudaEventRecord(x.events[2],x.stream));
  wallet_kernel<<<(n+block-1)/block,block,0,x.stream>>>(x.ents,x.pub,dcode,(uint16_t)depth,dsuffix,(int)pattern.size(),n,x.hits,x.count,HITCAP,x.partial,format,x.archive,search,dbest);
  VCK(cudaGetLastError());VCK(cudaEventRecord(x.events[3],x.stream));
  VCK(cudaMemcpyAsync(&x.host->found,x.count,sizeof(int),cudaMemcpyDeviceToHost,x.stream));
  VCK(cudaMemcpyAsync(&x.host->partial,x.partial,sizeof(unsigned long long),cudaMemcpyDeviceToHost,x.stream));
  if(x.archive)VCK(cudaMemcpyAsync(x.archiveHost,x.archive,(size_t)n*sizeof(ArchiveRecord),cudaMemcpyDeviceToHost,x.stream));
  VCK(cudaEventRecord(x.ready,x.stream));
 };
 uint64_t dispatched=0,processed=0;int outstanding=0,round=0;
 unsigned long long partialAll=0,hitsAll=0,batches=0;
 double timeDer=0,timeEd=0,timeTon=0;
 bool matched=false;
 auto start=std::chrono::steady_clock::now();
 std::cout<<"[START] GPU-only BIP39 -> PBKDF2(2048) -> SLIP10 -> Ed25519 -> WalletTg; keys="<<keys<<" format="<<format_s
  <<" suffix="<<pattern<<" subwalletId=2147450641 streams="<<streams<<" ed_mode="<<edmode<<"\n"<<std::flush;
 for(int i=0;i<streams&&dispatched<keys;i++){
  int n=(int)std::min((uint64_t)batch,keys-dispatched);enqueue(slot[i],dispatched,n);
  dispatched+=(uint64_t)n;outstanding++;
 }
 while(outstanding){
  Slot&x=slot[round%streams];round++;
  if(!x.active)throw std::runtime_error("Internal stream slot order failure");
  VCK(cudaEventSynchronize(x.ready));
  const double a=delta_ms(x.events[0],x.events[1]);
  const double b=delta_ms(x.events[1],x.events[2]);
  const double c=delta_ms(x.events[2],x.events[3]);
  timeDer+=a;timeEd+=b;timeTon+=c;
  if(x.host->found<0||x.host->found>HITCAP)throw std::runtime_error("HIT BUFFER OVERFLOW; reduce batch");
  std::vector<Hit> matches((size_t)x.host->found);
  if(!matches.empty()){
   VCK(cudaMemcpyAsync(matches.data(),x.hits,matches.size()*sizeof(Hit),cudaMemcpyDeviceToHost,x.stream));
   VCK(cudaStreamSynchronize(x.stream));
  }
  if(x.archive){archiveStream.write((const char*)x.archiveHost,(std::streamsize)x.n*sizeof(ArchiveRecord));archiveStream.flush();if(!archiveStream)throw std::runtime_error("Archive disk write failed");}
  if(selftest){
   std::vector<uint8_t> ents((size_t)x.n*16),pubs((size_t)x.n*32);
   VCK(cudaMemcpyAsync(ents.data(),x.ents,ents.size(),cudaMemcpyDeviceToHost,x.stream));
   VCK(cudaMemcpyAsync(pubs.data(),x.pub,pubs.size(),cudaMemcpyDeviceToHost,x.stream));
   VCK(cudaStreamSynchronize(x.stream));
   for(int i=0;i<x.n;i++){
    uint8_t hash[32];
    selftest_hash_kernel<<<1,1>>>(x.pub+(size_t)i*32,dcode,(uint16_t)depth,dtesthash);
    VCK(cudaGetLastError());VCK(cudaDeviceSynchronize());
    VCK(cudaMemcpy(hash,dtesthash,32,cudaMemcpyDeviceToHost));
    std::cout<<"[SELFTEST] index="<<i<<" entropy="<<hexstr(ents.data()+(size_t)i*16,16)
     <<" pub="<<hexstr(pubs.data()+(size_t)i*32,32)
     <<" raw_address_hash="<<hexstr(hash,32)<<"\n";
   }
  }else{
   for(const Hit&h:matches){
    if(h.index>=(uint64_t)x.n)throw std::runtime_error("Invalid match index");
    std::cout<<"[CANDIDATE] entropy="<<hexstr(h.entropy,16)
     <<" public="<<hexstr(h.pub,32)
     <<" raw="<<hexstr(h.addrhash,32)
     <<" kind="<<(int)h.kind<<" score="<<h.score
     <<" format="<<(h.bounce?"EQ":"UQ")
     <<" ordinal="<<(x.first+h.index)<<"\n"<<std::flush;
   }
  }
  processed+=(uint64_t)x.n;partialAll+=x.host->partial;
  hitsAll+=matches.size();batches++;matched|=!matches.empty();
  x.active=false;outstanding--;
  double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
  if(!selftest&&(batches%(uint64_t)logEvery==0||processed==keys||!matches.empty())){
   std::cout<<std::fixed<<std::setprecision(2)
    <<"[PROGRESS] keys="<<processed<<"/"<<keys<<" pct="<<(100.0*processed/keys)
    <<" speed="<<(processed/sec)<<"/s gpu_derive_ms="<<a
    <<" gpu_ed_ms="<<b<<" gpu_ton_ms="<<c
    <<" candidates="<<hitsAll<<" partial="<<partialAll<<" elapsed="<<sec<<"s\n"<<std::flush;
  }
  if(!(stopFirst&&matched)&&dispatched<keys){
   int n=(int)std::min((uint64_t)batch,keys-dispatched);
   enqueue(x,dispatched,n);dispatched+=(uint64_t)n;outstanding++;
  }
 }
 VCK(cudaDeviceSynchronize());
 double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
 std::cout<<std::fixed<<std::setprecision(2)
  <<"[TOTAL] checked="<<processed<<" seconds="<<sec<<" overall_per_s="<<(processed/sec)
  <<" pbkdf2_slip_gpu_ms="<<timeDer<<" ed25519_gpu_ms="<<timeEd
  <<" ton_gpu_ms="<<timeTon<<" sum_kernel_ms="<<(timeDer+timeEd+timeTon)
  <<" candidates="<<hitsAll<<" streams="<<streams<<" ed_mode="<<edmode<<"\n"<<std::flush;
 // cudaDeviceSynchronize above ensures no unfinished work accesses buffers.
 for(int i=0;i<streams;i++){
  Slot&x=slot[i];VCK(cudaFree(x.ents));VCK(cudaFree(x.priv));VCK(cudaFree(x.scalar));VCK(cudaFree(x.pub));
#ifdef V192_WARP2_PBKDF2
  VCK(cudaFree(x.warpPrep));
#endif
  if(x.archive){VCK(cudaFree(x.archive));VCK(cudaFreeHost(x.archiveHost));}
  VCK(cudaFree(x.hits));VCK(cudaFree(x.count));VCK(cudaFree(x.partial));
  VCK(cudaFreeHost(x.host));
  for(int e=0;e<4;e++)VCK(cudaEventDestroy(x.events[e]));
  VCK(cudaEventDestroy(x.ready));VCK(cudaStreamDestroy(x.stream));
 }
 VCK(cudaFree(dmaster));VCK(cudaFree(dcode));VCK(cudaFree(dsuffix));VCK(cudaFree(dtesthash));VCK(cudaFree(dbest));
 return 0;
 }catch(const std::exception&e){fprintf(stderr,"[ERROR] %s\n",e.what());return 3;}
}
