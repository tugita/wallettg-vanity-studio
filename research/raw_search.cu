// Raw private key search (TEST MODE): no BIP39, no PBKDF2, no SLIP-0010.
// One wallet = one random 32-byte Ed25519 seed -> public key -> TON address -> filter.
// Every candidate is re-verified independently by raw_verify.mjs before the GUI sees it.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <chrono>
#include <stdexcept>
#include <cuda_runtime.h>
#include <windows.h>
#include <bcrypt.h>
#include "../baseline/crypto_core.h"
#include "../baseline/ton_core.h"
#include "../baseline/ed25519_core.h"
#include "../baseline/wallet_search_gui.h"

struct RawHit{uint64_t index;uint8_t seed[32];uint8_t pub[32];uint8_t addrhash[32];uint8_t bounce;int score;uint8_t kind;};
struct DumpRec{uint8_t seed[32];uint8_t pub[32];uint8_t raw[32];};

__global__ void seed_kernel(const uint8_t* master,uint64_t first,uint8_t* seeds,int n){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 // HMAC-SHA512 PRF, domain-separated from the BIP39 production path.
 uint8_t msg[16]={'W','T','G','R','A','W','1',0,0,0,0,0,0,0,0,0};
 uint64_t k=first+(uint64_t)i;
 for(int j=0;j<8;j++)msg[8+j]=(uint8_t)(k>>(j*8));
 uint8_t d[64];hmac512(master,32,msg,16,d);
 for(int j=0;j<32;j++)seeds[(size_t)i*32+j]=d[j];
 for(int j=0;j<64;j++)d[j]=0;
}

__global__ void raw_wallet_kernel(const uint8_t* seeds,const uint8_t* codehash,uint16_t depth,
 int n,RawHit* found,int* count,int maxhits,int format,WTSearchConfig cfg,int* best_score){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 const uint8_t* seed=seeds+(size_t)i*32;
 uint8_t pub[32];ed25519_pub(seed,pub);
 uint8_t hash[32];ton_state_hash(pub,codehash,depth,hash);
 for(int bounce=0;bounce<2;bounce++){
  if((format==1&&bounce==0)||(format==2&&bounce==1))continue; // 1 EQ, 2 UQ, 3 BOTH
  char chars[49];wt_address_chars(hash,bounce,chars);
  int score=0;const int kind=wt_evaluate(chars,cfg,best_score,score);
  if(kind){
   const int idx=atomicAdd(count,1);
   if(idx<maxhits){
    RawHit&h=found[idx];
    h.index=i;h.bounce=(uint8_t)bounce;h.score=score;h.kind=(uint8_t)kind;
    for(int j=0;j<32;j++){h.seed[j]=seed[j];h.pub[j]=pub[j];h.addrhash[j]=hash[j];}
   }
  }
 }
}

__global__ void dump_kernel(const uint8_t* seeds,const uint8_t* codehash,uint16_t depth,int n,DumpRec* out){
 int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);if(i>=n)return;
 uint8_t pub[32];ed25519_pub(seeds+(size_t)i*32,pub);
 uint8_t hash[32];ton_state_hash(pub,codehash,depth,hash);
 for(int j=0;j<32;j++){out[i].seed[j]=seeds[(size_t)i*32+j];out[i].pub[j]=pub[j];out[i].raw[j]=hash[j];}
}

static bool secure_random(uint8_t* out,int n){
 return BCryptGenRandom(nullptr,(PUCHAR)out,(ULONG)n,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0;
}
static std::string hexstr(const uint8_t* p,int n){
 static const char a[]="0123456789abcdef";std::string s;
 for(int i=0;i<n;i++){s+=a[p[i]>>4];s+=a[p[i]&15];}return s;
}
static bool unhex(const std::string& s,uint8_t* out,int n){
 if(s.size()!=(size_t)n*2)return false;
 auto hd=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};
 for(int i=0;i<n;i++){int a=hd(s[2*i]),b=hd(s[2*i+1]);if(a<0||b<0)return false;out[i]=(uint8_t)((a<<4)|b);}
 return true;
}
static void ck(cudaError_t e,const char* what){
 if(e!=cudaSuccess)throw std::runtime_error(std::string(what)+": "+cudaGetErrorString(e));
}

int main(int argc,char** argv){
 try{
  std::string code,pattern="TUGITA",mode_s="pattern",pos_s="suffix",case_s="strict",metric_s="digits";
  long long keysArg=-1;
  int batch=65536,block=128,format=3,selftest=0,minimum=0,depth=0,nearMin=0;
  for(int i=1;i<argc;i++){
   std::string a=argv[i];
   if(a=="--selftest"&&i+1<argc){selftest=atoi(argv[++i]);continue;}
   if(i+1>=argc){fprintf(stderr,"[ERROR] missing value for %s\n",a.c_str());return 2;}
   const std::string v=argv[++i];
   if(a=="--codehash")code=v;
   else if(a=="--depth")depth=atoi(v.c_str());
   else if(a=="--pattern")pattern=v;
   else if(a=="--search-mode")mode_s=v;
   else if(a=="--position")pos_s=v;
   else if(a=="--case")case_s=v;
   else if(a=="--metric")metric_s=v;
   else if(a=="--near-min")nearMin=atoi(v.c_str());
   else if(a=="--keys")keysArg=strtoll(v.c_str(),nullptr,10);
   else if(a=="--batch")batch=atoi(v.c_str());
   else if(a=="--block")block=atoi(v.c_str());
   else if(a=="--format")format=v=="UQ"?2:v=="EQ"?1:v=="BOTH"?3:0;
   else if(a=="--minimum")minimum=atoi(v.c_str());
   else {fprintf(stderr,"[ERROR] unknown option %s\n",a.c_str());return 2;}
  }
  if(code.size()!=64||batch<1||batch>65536||
     (block!=64&&block!=128&&block!=256)||!format){fprintf(stderr,"[ERROR] bad arguments\n");return 2;}
  uint8_t codehash[32];if(!unhex(code,codehash,32)){fprintf(stderr,"[ERROR] bad codehash\n");return 2;}

  WTSearchConfig cfg{};
  if(mode_s=="pattern")cfg.mode=1;
  else if(mode_s=="mask")cfg.mode=3;
  else if(mode_s=="char")cfg.mode=4;
  else if(mode_s=="metric")cfg.mode=2;
  else {fprintf(stderr,"[ERROR] unknown search mode\n");return 2;}
  cfg.position=pos_s=="suffix"?0:pos_s=="prefix"?1:2;
  cfg.fold=case_s=="insensitive"?1:0;
  cfg.length=(int)pattern.size();
  cfg.minimum=minimum;
  cfg.near_min=0;
  if(cfg.mode==2){
   // Same 26 metric IDs as run.mjs / v12.cu. Order is part of the ABI.
   static const char* metricNames[]={"digits","lower","upper","symbols","repeated","run","letters",
    "same_letters","same_digits","same_symbols","dashes","underscores","digit_run","upper_run",
    "lower_run","dash_run","underscore_run","unique","adjacent_pairs","case_alternations",
    "digit_letter_alternations","letter_run","symbol_run","symbol_pairs","same_letters_fold","unique_digits"};
   int id=-1;
   for(int i=0;i<26;i++)if(metric_s==metricNames[i])id=i;
   if(id<0){fprintf(stderr,"[ERROR] unknown metric\n");return 2;}
   cfg.metric=id;
   cfg.pattern[0]='0';
  }else{
   if(pattern.empty()||pattern.size()>12){fprintf(stderr,"[ERROR] bad pattern\n");return 2;}
   if(nearMin<0||nearMin>12){fprintf(stderr,"[ERROR] bad near-min\n");return 2;}
   cfg.near_min=nearMin;
   const std::string abc=cfg.mode==3?"Aa9-_?":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
   int required=0;
   for(size_t i=0;i<pattern.size();i++){
    char c=pattern[i];
    if(abc.find(c)==std::string::npos){fprintf(stderr,"[ERROR] invalid pattern\n");return 2;}
    if(cfg.mode==3&&c!='?')required++;
    if((cfg.mode==1||cfg.mode==4)&&case_s=="upper"&&c>='a'&&c<='z')c-=32;
    if((cfg.mode==1||cfg.mode==4)&&case_s=="lower"&&c>='A'&&c<='Z')c+=32;
    cfg.pattern[i]=c;
   }
   if(cfg.mode==3&&(required<1||nearMin>required)){fprintf(stderr,"[ERROR] invalid mask\n");return 2;}
  }

  uint8_t master[32];
  if(selftest){for(int i=0;i<32;i++)master[i]=(uint8_t)i;}   // PUBLIC test master, never real keys
  else if(!secure_random(master,32)){fprintf(stderr,"[ERROR] CSPRNG failed\n");return 3;}

  uint8_t *dmaster=nullptr,*dseeds=nullptr,*dcode=nullptr;int *dcount=nullptr,*dbest=nullptr;
  RawHit *dhits=nullptr;DumpRec* ddump=nullptr;
  constexpr int HITCAP=4096;
  ck(cudaMalloc(&dmaster,32),"malloc");ck(cudaMalloc(&dcode,32),"malloc");
  ck(cudaMalloc(&dseeds,(size_t)batch*32),"malloc");
  ck(cudaMalloc(&dhits,(size_t)HITCAP*sizeof(RawHit)),"malloc");
  ck(cudaMalloc(&dcount,sizeof(int)),"malloc");ck(cudaMalloc(&dbest,sizeof(int)),"malloc");
  ck(cudaMemcpy(dmaster,master,32,cudaMemcpyHostToDevice),"copy");
  ck(cudaMemcpy(dcode,codehash,32,cudaMemcpyHostToDevice),"copy");
  ck(cudaMemset(dbest,0,sizeof(int)),"memset");

  if(selftest){
   const int m=selftest;
   if(m>batch){fprintf(stderr,"[ERROR] selftest count above batch\n");return 2;}
   ck(cudaMalloc(&ddump,(size_t)m*sizeof(DumpRec)),"malloc");
   seed_kernel<<<(m+block-1)/block,block>>>(dmaster,0,dseeds,m);ck(cudaGetLastError(),"seed");
   dump_kernel<<<(m+block-1)/block,block>>>(dseeds,dcode,(uint16_t)depth,m,ddump);ck(cudaGetLastError(),"dump");
   ck(cudaDeviceSynchronize(),"sync");
   std::vector<DumpRec> r((size_t)m);
   ck(cudaMemcpy(r.data(),ddump,r.size()*sizeof(DumpRec),cudaMemcpyDeviceToHost),"copy");
   for(int i=0;i<m;i++)
    printf("[SELFTEST] index=%d seed=%s pub=%s raw=%s\n",i,
      hexstr(r[i].seed,32).c_str(),hexstr(r[i].pub,32).c_str(),hexstr(r[i].raw,32).c_str());
   fflush(stdout);
   return 0;
  }

  const long long n=keysArg;
  if(n<1){fprintf(stderr,"[ERROR] bad key count\n");return 2;}
  printf("[START] raw-key search (no BIP39, no PBKDF2) mode=%s pattern=%s position=%s case=%s format=%d keys=%lld\n",
         mode_s.c_str(),pattern.c_str(),pos_s.c_str(),case_s.c_str(),format,n);
  fflush(stdout);

  auto start=std::chrono::steady_clock::now();
  long long done=0,totalHits=0,batches=0;
  while(done<n){
   const int m=(int)std::min<long long>(batch,n-done);
   seed_kernel<<<(m+block-1)/block,block>>>(dmaster,(uint64_t)done,dseeds,m);
   ck(cudaGetLastError(),"seed");
   ck(cudaMemset(dcount,0,sizeof(int)),"memset count");
   raw_wallet_kernel<<<(m+block-1)/block,block>>>(dseeds,dcode,(uint16_t)depth,m,
      dhits,dcount,HITCAP,format,cfg,dbest);
   ck(cudaGetLastError(),"wallet");
   ck(cudaDeviceSynchronize(),"sync");
   int found=0;ck(cudaMemcpy(&found,dcount,sizeof(int),cudaMemcpyDeviceToHost),"count");
   if(found>0){
    std::vector<RawHit> hits((size_t)std::min(found,HITCAP));
    ck(cudaMemcpy(hits.data(),dhits,hits.size()*sizeof(RawHit),cudaMemcpyDeviceToHost),"hits");
    for(const RawHit& h:hits)
     printf("[CANDIDATE] seed=%s pub=%s raw=%s kind=%d score=%d format=%s ordinal=%lld\n",
       hexstr(h.seed,32).c_str(),hexstr(h.pub,32).c_str(),hexstr(h.addrhash,32).c_str(),
       (int)h.kind,h.score,h.bounce?"EQ":"UQ",(long long)(done+(long long)h.index));
    fflush(stdout);
    totalHits+=(long long)hits.size();
   }
   done+=m;batches++;
   if(batches%4==0||done==n){
    const double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
    printf("[PROGRESS] keys=%lld/%lld speed=%.0f/s candidates=%lld elapsed=%.1fs\n",
      done,n,(double)done/sec,totalHits,sec);
    fflush(stdout);
   }
  }
  const double sec=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
  printf("[TOTAL] checked=%lld seconds=%.2f overall_per_s=%.0f candidates=%lld\n",n,sec,(double)n/sec,totalHits);
  return 0;
 }catch(const std::exception& e){fprintf(stderr,"[ERROR] %s\n",e.what());return 3;}
}
