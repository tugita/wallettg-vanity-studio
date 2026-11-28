#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include "ed25519_core.h"
static uint64_t rng=0xfedcba9876543210ULL;
static uint64_t nxt(){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return rng;}
int main(){
 int failures=0;
 for(int i=0;i<50000;i++){
  gf a,b,ref,got,sref,sgot;
  for(int j=0;j<16;j++){
   // Test canonical-ish limbs, plus high-amplitude intermediates and negatives.
   const int width=(i%3==0?65536:(i%3==1?1<<19:1<<22));
   a[j]=(int64_t)((int64_t)(nxt()%(2*width+1))-width);
   b[j]=(int64_t)((int64_t)(nxt()%(2*width+1))-width);
  }
  gf_mul_schoolbook(ref,a,b);
  gf_mul(got,a,b);
  for(int j=0;j<16;j++)if(ref[j]!=got[j]){fprintf(stderr,"FAIL mul vector=%d limb=%d\n",i,j);return 2;}
  gf_sq(sref,a);gf_mul_schoolbook(sgot,a,a);
  for(int j=0;j<16;j++)if(sref[j]!=sgot[j]){fprintf(stderr,"FAIL sq vector=%d limb=%d\n",i,j);return 3;}
 }
 puts("PASS: 50,000 polynomial multiplier and square cross-checks");
 return failures;
}
