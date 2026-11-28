#pragma once
#include "crypto_core.h"
HD DI void ton_data_hash(const uint8_t pub[32],uint8_t out[32]){
  uint8_t bytes[43];for(int i=0;i<43;i++)bytes[i]=0;
  bytes[1]=82; // ordinary cell: 41 bytes (revision+seqno+subwallet+pubkey)
  bytes[7]=0x7f;bytes[8]=0xff;bytes[9]=0x7f;bytes[10]=0x11; // 0x7FFF7F11
  for(int i=0;i<32;i++)bytes[11+i]=pub[i];
  sha256_short(bytes,43,out);
}
HD DI void ton_state_hash(const uint8_t pub[32],const uint8_t code_hash[32],uint16_t code_depth,uint8_t out[32]){
 uint8_t dh[32];ton_data_hash(pub,dh);
 uint8_t s[71];for(int i=0;i<71;i++)s[i]=0;
 s[0]=2;s[1]=1;s[2]=0x34;s[3]=(uint8_t)(code_depth>>8);s[4]=(uint8_t)code_depth;
 for(int i=0;i<32;i++){s[7+i]=code_hash[i];s[39+i]=dh[i];}
 sha256_short(s,71,out);
}
HD DI uint16_t ton_crc16(const uint8_t*b,int n){uint16_t crc=0;for(int i=0;i<n;i++){crc ^= (uint16_t)b[i]<<8;for(int j=0;j<8;j++)crc=(crc&0x8000)?(uint16_t)((crc<<1)^0x1021):(uint16_t)(crc<<1);}return crc;}
HD DI int ton_base64_char(const uint8_t*b,int char_index){int bit=char_index*6,offs=bit>>3,sh=bit&7;unsigned v=((unsigned)b[offs]<<8)|(offs<35?b[offs+1]:0);return (v>>(10-sh))&63;}
HD DI int ton_suffix_match(const uint8_t addr_hash[32],const uint8_t *target,int len,int bounce,uint8_t *matched){
 uint8_t bytes[36];bytes[0]=(bounce?0x11:0x51);bytes[1]=0;
 for(int i=0;i<32;i++)bytes[2+i]=addr_hash[i];
#ifdef V10_TON_PREFILTER
 // Base64 characters 0..44 use only the 34 address bytes, NOT the CRC16.
 // Compare those characters first and compute the 34-byte CRC only for the
 // rare matches. For UQ...TUGITA, the first three suffix characters are
 // checked before CRC (probability ~1/262144 for a random address).
 // Initialize these bytes as the base64 helper reads one byte past the index.
 bytes[34]=0;bytes[35]=0;
 int matched_count=0;
 for(int j=0;j<len && 48-len+j<=44;j++){
   if(ton_base64_char(bytes,48-len+j)!=target[j]){
     *matched=(uint8_t)matched_count;return 0;
   }
   matched_count++;
 }
#ifdef V176_TON_PREFILTER20
 // For a six-character suffix the first 3 Base64 digits contain 18 hash
 // bits and the upper two bits of the fourth digit are also hash bits.
 // Validate all 20 bits BEFORE computing CRC16. The remaining 4 bits
 // of the fourth digit depend on CRC16 and are checked below.
 if(len==6 && matched_count==3){
   if((ton_base64_char(bytes,45)>>4)!=(target[3]>>4)){
     *matched=(uint8_t)matched_count;return 0;
   }
 }
#endif
 uint16_t crc=ton_crc16(bytes,34);
 bytes[34]=(uint8_t)(crc>>8);bytes[35]=(uint8_t)crc;
 for(int j=matched_count;j<len;j++){
   if(ton_base64_char(bytes,48-len+j)!=target[j]){
     *matched=(uint8_t)matched_count;return 0;
   }
   matched_count++;
 }
 *matched=(uint8_t)matched_count;return matched_count==len;
#else
 uint16_t crc=ton_crc16(bytes,34);bytes[34]=(uint8_t)(crc>>8);bytes[35]=(uint8_t)crc;
 int n=0;for(int j=0;j<len;j++){if(ton_base64_char(bytes,48-len+j)!=target[j])break;n++;}
 *matched=(uint8_t)n;return n==len;
#endif
}
