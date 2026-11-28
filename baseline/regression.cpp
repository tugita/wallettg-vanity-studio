// CPU-only reference checks for the cryptographic functions shared with CUDA.
// Run with g++ -O3 -std=c++17 regression.cpp -o regression && ./regression.
#include "ed25519_core.h"
#include "ton_core.h"
#include <iostream>
#include <iomanip>
#include <string>
#include <random>
#include <cstring>
#include <chrono>
#include <vector>

std::string hex(const uint8_t* p, size_t n){
 const char *c="0123456789abcdef";std::string r;
 for(size_t i=0;i<n;i++){r+=c[p[i]>>4];r+=c[p[i]&15];}return r;
}
void unhex(const std::string& s, uint8_t* p){for(size_t i=0;i<s.size()/2;i++)p[i]=(uint8_t)std::stoi(s.substr(2*i,2),nullptr,16);}
void must(bool x,const std::string& reason){if(!x){std::cerr<<"FAIL: "<<reason<<"\n";std::exit(1);}}

// Independent original SHA-512 schedule (not the V5 tiled implementation).
void reference_compress512_words(uint64_t *state,uint64_t w[16]){
 uint64_t a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
 for(int t=0;t<80;t++){
   uint64_t wt;
   if(t<16)wt=w[t];
   else{
     int j=t&15;uint64_t x=w[(t-15)&15],y=w[(t-2)&15];
     wt=w[j]+(ror64(x,1)^ror64(x,8)^(x>>7))+w[(t-7)&15]+(ror64(y,19)^ror64(y,61)^(y>>6));w[j]=wt;
   }
   uint64_t T1=h+(ror64(e,14)^ror64(e,18)^ror64(e,41))+((e&f)^(~e&g))+SHA512K[t]+wt;
   uint64_t T2=(ror64(a,28)^ror64(a,34)^ror64(a,39))+((a&b)^(a&c)^(b&c));
   h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2;
 }
 state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
}

int main(){
 uint8_t got[64];
 sha512_short((const uint8_t*)"abc",3,got);
 must(hex(got,64)=="ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f","SHA512 RFC");
 sha256_short((const uint8_t*)"abc",3,got);
 must(hex(got,32)=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA256 RFC");
 std::mt19937_64 rng(0x20261016ULL);
 for(int t=0;t<2048;t++){
  uint64_t state[8],referenceState[8],schedule[16],referenceSchedule[16];
  for(int i=0;i<8;i++){state[i]=rng();referenceState[i]=state[i];}
  for(int i=0;i<16;i++){schedule[i]=rng();referenceSchedule[i]=schedule[i];}
  compress512_words(state,schedule);
  reference_compress512_words(referenceState,referenceSchedule);
  for(int i=0;i<8;i++)must(state[i]==referenceState[i],"SHA512 80-round random state");
  for(int i=0;i<16;i++)must(schedule[i]==referenceSchedule[i],"SHA512 ring buffer equivalence");
 }

 for(int klen: {0,1,16,32,64,100,120}){
   uint8_t key[128];for(auto &x:key)x=(uint8_t)rng();
   Hmac512 ctx;hmac512_init(ctx,key,klen);
   for(int trial=0;trial<16;trial++){
     uint8_t msg[64];for(auto &x:msg)x=(uint8_t)rng();
     uint8_t reference[64];hmac512_eval(ctx,msg,64,reference);
     uint64_t words[8],result[8];for(int i=0;i<8;i++)words[i]=load64(msg+i*8);
     hmac512_eval64_words(ctx,words,result);
     for(int i=0;i<8;i++)must(result[i]==load64(reference+i*8),"HMAC512 fixed-64 test");
     hmac512_eval64_words(ctx,words,words);
     for(int i=0;i<8;i++)must(words[i]==load64(reference+i*8),"HMAC512 in-place test");
   }
 }
 const std::string mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
 pbkdf2_bip39((const uint8_t*)mnemonic.data(),(int)mnemonic.size(),got);
 must(hex(got,64)=="5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4","BIP39 PBKDF2 vector");
 uint8_t priv[32],pub[32];slip10(got,priv);ed25519_pub(priv,pub);
 must(hex(pub,32)=="7952e94118f34607c75e23258dd9220d66ccac5a3ee074125c25068e8107bfbf","SLIP10+Ed25519 BIP39 vector");
 for(const auto& pair:std::vector<std::pair<std::string,std::string>>{
  {"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "b6a6d8921942dd9806607ebc2750416b289adea669198769f2e15ed926c3aa92bf88ece232317b4ea463e84b0fcd3b53577812ee449ccc448eb45e6f544e25b6"},
  {"legal winner thank year wave sausage worth useful legal winner thank yellow", "878386efb78845b3355bd15ea4d39ef97d179cb712b77d5c12b6be415fffeffe5f377ba02bf3f8544ab800b955e51fbff09828f682052a20faa6addbbddfb096"}
 }){
   pbkdf2_bip39((const uint8_t*)pair.first.data(),(int)pair.first.size(),got);
   must(hex(got,64)==pair.second,"BIP39 PBKDF2 varied phrase");
 }
 for(const auto &pair:std::vector<std::pair<std::string,std::string>>{
  {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"},
  {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"}}){
   unhex(pair.first,priv);ed25519_pub(priv,pub);must(hex(pub,32)==pair.second,"Ed25519 RFC8032 vector");
 }
 // Validate split Ed25519 stages against the fused original for random secrets.
 for(int trial=0;trial<48;trial++){
  uint8_t randomSeed[32],scalar[32],fusedPub[32],splitPub[32];
  for(int j=0;j<32;j++)randomSeed[j]=(uint8_t)rng();
  ed25519_pub(randomSeed,fusedPub);
  ed25519_clamp_seed(randomSeed,scalar);
  ed25519_from_clamped_scalar(scalar,splitPub);
  must(std::memcmp(fusedPub,splitPub,32)==0,"Ed25519 split vs fused public key");
 }
 for(int trial=0;trial<1000;trial++){
   gf a,x,y;for(int j=0;j<16;j++)a[j]=(int64_t)(rng()%65536);
   gf_mul(x,a,a);gf_sq(y,a);
   for(int j=0;j<16;j++)must(x[j]==y[j],"Ed25519 gf_sq vs gf_mul field limbs");
   gf_copy(y,a);gf_sq(y,y);
   for(int j=0;j<16;j++)must(x[j]==y[j],"Ed25519 gf_sq in-place");
 }
 uint8_t codehash[32],address[32];unhex("9149ae51c1e4689710cebf7830297b16acfbadb363a920a537893e7ffeeca768",codehash);
 unhex("7952e94118f34607c75e23258dd9220d66ccac5a3ee074125c25068e8107bfbf",pub);
 ton_state_hash(pub,codehash,0,address);
 must(hex(address,32)=="f8776a73afe5b88f3875c0e779d87aec1fbad16a0ce44943c2dff8c280cc662b","TON StateInit hash");
 std::cout<<"PASS: SHA512 80-round random x2048, SHA256/SHA512, HMAC512 64B x224, BIP39 PBKDF2 x3, SLIP10, RFC8032 Ed25519 x2, gf_sq x1000, TON\n";
}
