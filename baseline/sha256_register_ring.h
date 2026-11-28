#pragma once
// V10 SHA-256 register-resident 16 word schedule.
// Retains SHA-256 64 rounds; no secret-dependent branches.
HD DI void compress256_reg_ring(uint32_t *state,const uint8_t *block){
 uint32_t w00=load32(block+0);
 uint32_t w01=load32(block+4);
 uint32_t w02=load32(block+8);
 uint32_t w03=load32(block+12);
 uint32_t w04=load32(block+16);
 uint32_t w05=load32(block+20);
 uint32_t w06=load32(block+24);
 uint32_t w07=load32(block+28);
 uint32_t w08=load32(block+32);
 uint32_t w09=load32(block+36);
 uint32_t w10=load32(block+40);
 uint32_t w11=load32(block+44);
 uint32_t w12=load32(block+48);
 uint32_t w13=load32(block+52);
 uint32_t w14=load32(block+56);
 uint32_t w15=load32(block+60);
 uint32_t a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
#define V10_S0(x) (ror32((x),7)^ror32((x),18)^((x)>>3))
#define V10_S1(x) (ror32((x),17)^ror32((x),19)^((x)>>10))
#define V10_STEP(W,I) do { \
  const uint32_t temp1=h+(ror32(e,6)^ror32(e,11)^ror32(e,25))+((e&f)^(~e&g))+SHA256K[(I)]+(W); \
  const uint32_t temp2=(ror32(a,2)^ror32(a,13)^ror32(a,22))+((a&b)^(a&c)^(b&c)); \
  h=g;g=f;f=e;e=d+temp1;d=c;c=b;b=a;a=temp1+temp2; \
} while(0)
 V10_STEP(w00,0);
 V10_STEP(w01,1);
 V10_STEP(w02,2);
 V10_STEP(w03,3);
 V10_STEP(w04,4);
 V10_STEP(w05,5);
 V10_STEP(w06,6);
 V10_STEP(w07,7);
 V10_STEP(w08,8);
 V10_STEP(w09,9);
 V10_STEP(w10,10);
 V10_STEP(w11,11);
 V10_STEP(w12,12);
 V10_STEP(w13,13);
 V10_STEP(w14,14);
 V10_STEP(w15,15);
 for(int group=1;group<4;group++){
  w00 += V10_S0(w01)+w09+V10_S1(w14); V10_STEP(w00,group*16+0);
  w01 += V10_S0(w02)+w10+V10_S1(w15); V10_STEP(w01,group*16+1);
  w02 += V10_S0(w03)+w11+V10_S1(w00); V10_STEP(w02,group*16+2);
  w03 += V10_S0(w04)+w12+V10_S1(w01); V10_STEP(w03,group*16+3);
  w04 += V10_S0(w05)+w13+V10_S1(w02); V10_STEP(w04,group*16+4);
  w05 += V10_S0(w06)+w14+V10_S1(w03); V10_STEP(w05,group*16+5);
  w06 += V10_S0(w07)+w15+V10_S1(w04); V10_STEP(w06,group*16+6);
  w07 += V10_S0(w08)+w00+V10_S1(w05); V10_STEP(w07,group*16+7);
  w08 += V10_S0(w09)+w01+V10_S1(w06); V10_STEP(w08,group*16+8);
  w09 += V10_S0(w10)+w02+V10_S1(w07); V10_STEP(w09,group*16+9);
  w10 += V10_S0(w11)+w03+V10_S1(w08); V10_STEP(w10,group*16+10);
  w11 += V10_S0(w12)+w04+V10_S1(w09); V10_STEP(w11,group*16+11);
  w12 += V10_S0(w13)+w05+V10_S1(w10); V10_STEP(w12,group*16+12);
  w13 += V10_S0(w14)+w06+V10_S1(w11); V10_STEP(w13,group*16+13);
  w14 += V10_S0(w15)+w07+V10_S1(w12); V10_STEP(w14,group*16+14);
  w15 += V10_S0(w00)+w08+V10_S1(w13); V10_STEP(w15,group*16+15);
 }
 state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
#undef V10_STEP
#undef V10_S0
#undef V10_S1
}
