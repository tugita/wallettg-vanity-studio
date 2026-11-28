#pragma once
// WalletTg Studio: one candidate per lane, UI-only screening, exact keys unchanged.
// All scores count address characters [2..47], excluding fixed UQ/EQ prefix.
struct WTSearchConfig {
 int mode;       // 0 legacy suffix, 1 literal pattern, 2 metric, 3 structural mask, 4 desired character anywhere
 int position;   // 0 suffix, 1 prefix (at body index 2), 2 anywhere in body
 int fold;       // 0 strict, 1 ASCII case-insensitive (upper/lower canonicalized host side)
 int length;
 char pattern[13];
 int near_min;   // >0 allows near matches (aligned positions)
 int metric;     // Stable metric IDs 0..25 (see run.mjs and v12.cu)
 int minimum;    // 0 means live max-records, positive means threshold
};
HD DI int wt_ascii_fold(int c) {return c>='A'&&c<='Z'?c+32:c;}
HD DI int wt_equal(int a,int b,int fold) {return fold?wt_ascii_fold(a)==wt_ascii_fold(b):a==b;}
HD DI void wt_address_chars(const uint8_t hash[32],int bounce,char chars[49]) {
 uint8_t bytes[36]; bytes[0]=bounce?0x11:0x51;bytes[1]=0;
 for(int j=0;j<32;j++)bytes[j+2]=hash[j];
 uint16_t crc=ton_crc16(bytes,34);bytes[34]=(uint8_t)(crc>>8);bytes[35]=(uint8_t)crc;
 const char *alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
 for(int j=0;j<48;j++)chars[j]=alphabet[ton_base64_char(bytes,j)];
 chars[48]=0;
}
// Body is 46 URL-safe Base64 symbols; the immutable UQ prefix is excluded.
HD DI int wt_metric_extra(const char chars[49],int metric) {
 int digits=0,lower=0,upper=0,symbols=0,dashes=0,underscores=0;
 int longest=0,run=0,bestfreq=0,digitRun=0,upperRun=0,lowerRun=0;
 int dashRun=0,underRun=0,letterRun=0,symbolRun=0;
 int bestDigitRun=0,bestUpperRun=0,bestLowerRun=0;
 int bestDashRun=0,bestUnderRun=0,bestLetterRun=0,bestSymbolRun=0;
 int adjacentPairs=0,caseAlternations=0,digitLetterAlternations=0,symbolPairs=0;
 int unique=0,uniqueDigits=0; unsigned long long seen=0;
 for(int i=2;i<48;i++){
  const char c=chars[i],prev=i>2?chars[i-1]:0;
  const int isDigit=c>='0'&&c<='9',isLower=c>='a'&&c<='z',isUpper=c>='A'&&c<='Z';
  const int isDash=c=='-',isUnder=c=='_',isSymbol=isDash||isUnder,isLetter=isLower||isUpper;
  digits+=isDigit;lower+=isLower;upper+=isUpper;symbols+=isSymbol;
  dashes+=isDash;underscores+=isUnder;
  run=i>2&&prev==c?run+1:1;if(run>longest)longest=run;
  digitRun=isDigit?digitRun+1:0;if(digitRun>bestDigitRun)bestDigitRun=digitRun;
  upperRun=isUpper?upperRun+1:0;if(upperRun>bestUpperRun)bestUpperRun=upperRun;
  lowerRun=isLower?lowerRun+1:0;if(lowerRun>bestLowerRun)bestLowerRun=lowerRun;
  dashRun=isDash?dashRun+1:0;if(dashRun>bestDashRun)bestDashRun=dashRun;
  underRun=isUnder?underRun+1:0;if(underRun>bestUnderRun)bestUnderRun=underRun;
  letterRun=isLetter?letterRun+1:0;if(letterRun>bestLetterRun)bestLetterRun=letterRun;
  symbolRun=isSymbol?symbolRun+1:0;if(symbolRun>bestSymbolRun)bestSymbolRun=symbolRun;
  adjacentPairs+=(i>2&&prev==c);symbolPairs+=(i>2&&prev==c&&isSymbol);
  caseAlternations+=(i>2&&((prev>='A'&&prev<='Z'&&isLower)||(prev>='a'&&prev<='z'&&isUpper)));
  const int prevDigit=prev>='0'&&prev<='9',prevLetter=(prev>='A'&&prev<='Z')||(prev>='a'&&prev<='z');
  digitLetterAlternations+=(i>2&&((prevDigit&&isLetter)||(prevLetter&&isDigit)));
  if(metric==17||metric==25){
   const int idx=isUpper?(c-'A'):isLower?(c-'a'+26):isDigit?(c-'0'+52):isDash?62:63;
   const unsigned long long bit=1ULL<<idx;
   if(!(seen&bit)){unique++;if(isDigit)uniqueDigits++;seen|=bit;}
  }
  if(metric==4||metric==7||metric==8||metric==9||metric==24){
   const int suitable=metric==4 || (metric==7 && isLetter) || (metric==8&&isDigit) ||
       (metric==9&&isSymbol) || (metric==24&&isLetter);
   if(suitable){int freq=0;for(int j=2;j<48;j++){
    const char v=chars[j];
    freq+=(metric==24?wt_ascii_fold(v)==wt_ascii_fold(c):v==c);
   }
   if(freq>bestfreq)bestfreq=freq;}
  }
 }
 if(metric==0)return digits;
 if(metric==1)return lower;
 if(metric==2)return upper;
 if(metric==3)return symbols;
 if(metric==4||metric==7||metric==8||metric==9||metric==24)return bestfreq;
 if(metric==5)return longest;
 if(metric==6)return lower+upper;
 if(metric==10)return dashes;
 if(metric==11)return underscores;
 if(metric==12)return bestDigitRun;
 if(metric==13)return bestUpperRun;
 if(metric==14)return bestLowerRun;
 if(metric==15)return bestDashRun;
 if(metric==16)return bestUnderRun;
 if(metric==17)return unique;
 if(metric==18)return adjacentPairs;
 if(metric==19)return caseAlternations;
 if(metric==20)return digitLetterAlternations;
 if(metric==21)return bestLetterRun;
 if(metric==22)return bestSymbolRun;
 if(metric==23)return symbolPairs;
 if(metric==25)return uniqueDigits;
 return 0;
}
HD DI int wt_metric(const char chars[49],int metric) {
 if(metric>=10)return wt_metric_extra(chars,metric);
 int digits=0,lower=0,upper=0,symbols=0,longest=0,run=0,bestfreq=0;
 // Characters [2,48) exclude the invariant UQ/EQ prefix.
 for(int i=2;i<48;i++){
  const char c=chars[i];
  digits+=(c>='0'&&c<='9'); lower+=(c>='a'&&c<='z');upper+=(c>='A'&&c<='Z');
  symbols+=(c=='-'||c=='_');
  run=i>2&&chars[i-1]==c?run+1:1;if(run>longest)longest=run;
  if(metric==4||metric==7||metric==8||metric==9){
   int suitable=metric==4 || (metric==7 && ((c>='A'&&c<='Z')||(c>='a'&&c<='z'))) ||
     (metric==8 && c>='0'&&c<='9') || (metric==9 && (c=='-'||c=='_'));
   if(suitable){int freq=0;for(int j=2;j<48;j++)freq+=chars[j]==c;if(freq>bestfreq)bestfreq=freq;}
  }
 }
 if(metric==0)return digits;
 if(metric==1)return lower;
 if(metric==2)return upper;
 if(metric==3)return symbols;
 if(metric==4||metric==7||metric==8||metric==9)return bestfreq;
 if(metric==5)return longest;
 return lower+upper;
}
HD DI int wt_aligned(const char a[49],const WTSearchConfig &cfg) {
 int best=0;
 const int first=cfg.position==0?48-cfg.length:2;
 const int last=cfg.position==0?first:(cfg.position==1?2:48-cfg.length);
 for(int start=first;start<=last;start++){
  int matches=0;
  for(int i=0;i<cfg.length;i++){
   if(cfg.mode==3){
    const char token=cfg.pattern[i],c=a[start+i];
    if(token=='A')matches+=(c>='A'&&c<='Z');
    else if(token=='a')matches+=(c>='a'&&c<='z');
    else if(token=='9')matches+=(c>='0'&&c<='9');
    else if(token=='-')matches+=(c=='-');
    else if(token=='_')matches+=(c=='_');
    // '?' is an unrestricted slot: never counted toward similarity.
   }else matches+=wt_equal(a[start+i],cfg.pattern[i],cfg.fold);
  }
  if(matches>best)best=matches;
 }
 return best;
}
HD DI int wt_mask_required(const WTSearchConfig &cfg){
 int n=0;for(int i=0;i<cfg.length;i++)n+=(cfg.pattern[i]!='?');return n;
}
HD DI int wt_character_count(const char chars[49],const WTSearchConfig &cfg) {
 // Count *all* occurrences in the 46 mutable Base64url symbols. Ignore fixed UQ.
 int count=0;
 for(int i=2;i<48;i++)count+=wt_equal(chars[i],cfg.pattern[0],cfg.fold);
 return count;
}
// kind 0 discard, 1 exact, 2 near, 3 record
HD DI int wt_evaluate(const char chars[49],const WTSearchConfig &cfg,int *best_score,int &score){
 if(cfg.mode==1||cfg.mode==3){
  score=wt_aligned(chars,cfg);
  const int required=cfg.mode==3?wt_mask_required(cfg):cfg.length;
  if(score==required)return 1;
  if(cfg.near_min>0 && score>=cfg.near_min)return 2;
  return 0;
 }
 if(cfg.mode==4){
  score=wt_character_count(chars,cfg);
  if(cfg.minimum>0)return score>=cfg.minimum?1:0;
  const int previous=atomicMax(best_score,score);
  return score>previous?3:0;
 }
 if(cfg.mode==2){
  score=wt_metric(chars,cfg.metric);
  if(cfg.minimum>0)return score>=cfg.minimum?1:0;
  // Avoid recording identical scores for every address when searching for the max.
  int previous=atomicMax(best_score,score);
  return score>previous?3:0;
 }
 return 0;
}
