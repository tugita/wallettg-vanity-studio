// GENERATED SOURCE: register-resident SHA-512 16-word schedule research.
// V8_REG_RING16: unroll 16 rounds, loop over remaining four 16-round groups.
// V8_REG_RING80: unroll all 80 rounds with constant K index (research only).
// Keep this function mathematically equivalent to SHA-512 reference.
#pragma once
HD DI void compress512_reg_ring(uint64_t *state,uint64_t words[16]) {
 uint64_t w00 = words[0];
 uint64_t w01 = words[1];
 uint64_t w02 = words[2];
 uint64_t w03 = words[3];
 uint64_t w04 = words[4];
 uint64_t w05 = words[5];
 uint64_t w06 = words[6];
 uint64_t w07 = words[7];
 uint64_t w08 = words[8];
 uint64_t w09 = words[9];
 uint64_t w10 = words[10];
 uint64_t w11 = words[11];
 uint64_t w12 = words[12];
 uint64_t w13 = words[13];
 uint64_t w14 = words[14];
 uint64_t w15 = words[15];
 uint64_t a=state[0],b=state[1],c=state[2],d=state[3];
 uint64_t e=state[4],f=state[5],g=state[6],h=state[7];
#if defined(V11_SHA_BOOLEAN)
#define V11_CH(x,y,z) ((z)^((x)&((y)^(z))))
#define V11_MAJ(x,y,z) (((x)&(y))^(((x)^(y))&(z)))
#else
#define V11_CH(x,y,z) (((x)&(y))^(~(x)&(z)))
#define V11_MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#endif
#define V8_S0(x) (ror64((x),1)^ror64((x),8)^((x)>>7))
#define V8_S1(x) (ror64((x),19)^ror64((x),61)^((x)>>6))
#define V8_STEP(WORD, INDEX) do { \
    const uint64_t temp1=h+(ror64(e,14)^ror64(e,18)^ror64(e,41))+V11_CH(e,f,g)+SHA512K[(INDEX)]+(WORD); \
    const uint64_t temp2=(ror64(a,28)^ror64(a,34)^ror64(a,39))+V11_MAJ(a,b,c); \
    h=g;g=f;f=e;e=d+temp1;d=c;c=b;b=a;a=temp1+temp2; \
} while(0)
 V8_STEP(w00,0);
 V8_STEP(w01,1);
 V8_STEP(w02,2);
 V8_STEP(w03,3);
 V8_STEP(w04,4);
 V8_STEP(w05,5);
 V8_STEP(w06,6);
 V8_STEP(w07,7);
 V8_STEP(w08,8);
 V8_STEP(w09,9);
 V8_STEP(w10,10);
 V8_STEP(w11,11);
 V8_STEP(w12,12);
 V8_STEP(w13,13);
 V8_STEP(w14,14);
 V8_STEP(w15,15);
#if defined(V8_REG_RING80)
 w00 += V8_S0(w01) + w09 + V8_S1(w14); V8_STEP(w00,16);
 w01 += V8_S0(w02) + w10 + V8_S1(w15); V8_STEP(w01,17);
 w02 += V8_S0(w03) + w11 + V8_S1(w00); V8_STEP(w02,18);
 w03 += V8_S0(w04) + w12 + V8_S1(w01); V8_STEP(w03,19);
 w04 += V8_S0(w05) + w13 + V8_S1(w02); V8_STEP(w04,20);
 w05 += V8_S0(w06) + w14 + V8_S1(w03); V8_STEP(w05,21);
 w06 += V8_S0(w07) + w15 + V8_S1(w04); V8_STEP(w06,22);
 w07 += V8_S0(w08) + w00 + V8_S1(w05); V8_STEP(w07,23);
 w08 += V8_S0(w09) + w01 + V8_S1(w06); V8_STEP(w08,24);
 w09 += V8_S0(w10) + w02 + V8_S1(w07); V8_STEP(w09,25);
 w10 += V8_S0(w11) + w03 + V8_S1(w08); V8_STEP(w10,26);
 w11 += V8_S0(w12) + w04 + V8_S1(w09); V8_STEP(w11,27);
 w12 += V8_S0(w13) + w05 + V8_S1(w10); V8_STEP(w12,28);
 w13 += V8_S0(w14) + w06 + V8_S1(w11); V8_STEP(w13,29);
 w14 += V8_S0(w15) + w07 + V8_S1(w12); V8_STEP(w14,30);
 w15 += V8_S0(w00) + w08 + V8_S1(w13); V8_STEP(w15,31);
 w00 += V8_S0(w01) + w09 + V8_S1(w14); V8_STEP(w00,32);
 w01 += V8_S0(w02) + w10 + V8_S1(w15); V8_STEP(w01,33);
 w02 += V8_S0(w03) + w11 + V8_S1(w00); V8_STEP(w02,34);
 w03 += V8_S0(w04) + w12 + V8_S1(w01); V8_STEP(w03,35);
 w04 += V8_S0(w05) + w13 + V8_S1(w02); V8_STEP(w04,36);
 w05 += V8_S0(w06) + w14 + V8_S1(w03); V8_STEP(w05,37);
 w06 += V8_S0(w07) + w15 + V8_S1(w04); V8_STEP(w06,38);
 w07 += V8_S0(w08) + w00 + V8_S1(w05); V8_STEP(w07,39);
 w08 += V8_S0(w09) + w01 + V8_S1(w06); V8_STEP(w08,40);
 w09 += V8_S0(w10) + w02 + V8_S1(w07); V8_STEP(w09,41);
 w10 += V8_S0(w11) + w03 + V8_S1(w08); V8_STEP(w10,42);
 w11 += V8_S0(w12) + w04 + V8_S1(w09); V8_STEP(w11,43);
 w12 += V8_S0(w13) + w05 + V8_S1(w10); V8_STEP(w12,44);
 w13 += V8_S0(w14) + w06 + V8_S1(w11); V8_STEP(w13,45);
 w14 += V8_S0(w15) + w07 + V8_S1(w12); V8_STEP(w14,46);
 w15 += V8_S0(w00) + w08 + V8_S1(w13); V8_STEP(w15,47);
 w00 += V8_S0(w01) + w09 + V8_S1(w14); V8_STEP(w00,48);
 w01 += V8_S0(w02) + w10 + V8_S1(w15); V8_STEP(w01,49);
 w02 += V8_S0(w03) + w11 + V8_S1(w00); V8_STEP(w02,50);
 w03 += V8_S0(w04) + w12 + V8_S1(w01); V8_STEP(w03,51);
 w04 += V8_S0(w05) + w13 + V8_S1(w02); V8_STEP(w04,52);
 w05 += V8_S0(w06) + w14 + V8_S1(w03); V8_STEP(w05,53);
 w06 += V8_S0(w07) + w15 + V8_S1(w04); V8_STEP(w06,54);
 w07 += V8_S0(w08) + w00 + V8_S1(w05); V8_STEP(w07,55);
 w08 += V8_S0(w09) + w01 + V8_S1(w06); V8_STEP(w08,56);
 w09 += V8_S0(w10) + w02 + V8_S1(w07); V8_STEP(w09,57);
 w10 += V8_S0(w11) + w03 + V8_S1(w08); V8_STEP(w10,58);
 w11 += V8_S0(w12) + w04 + V8_S1(w09); V8_STEP(w11,59);
 w12 += V8_S0(w13) + w05 + V8_S1(w10); V8_STEP(w12,60);
 w13 += V8_S0(w14) + w06 + V8_S1(w11); V8_STEP(w13,61);
 w14 += V8_S0(w15) + w07 + V8_S1(w12); V8_STEP(w14,62);
 w15 += V8_S0(w00) + w08 + V8_S1(w13); V8_STEP(w15,63);
 w00 += V8_S0(w01) + w09 + V8_S1(w14); V8_STEP(w00,64);
 w01 += V8_S0(w02) + w10 + V8_S1(w15); V8_STEP(w01,65);
 w02 += V8_S0(w03) + w11 + V8_S1(w00); V8_STEP(w02,66);
 w03 += V8_S0(w04) + w12 + V8_S1(w01); V8_STEP(w03,67);
 w04 += V8_S0(w05) + w13 + V8_S1(w02); V8_STEP(w04,68);
 w05 += V8_S0(w06) + w14 + V8_S1(w03); V8_STEP(w05,69);
 w06 += V8_S0(w07) + w15 + V8_S1(w04); V8_STEP(w06,70);
 w07 += V8_S0(w08) + w00 + V8_S1(w05); V8_STEP(w07,71);
 w08 += V8_S0(w09) + w01 + V8_S1(w06); V8_STEP(w08,72);
 w09 += V8_S0(w10) + w02 + V8_S1(w07); V8_STEP(w09,73);
 w10 += V8_S0(w11) + w03 + V8_S1(w08); V8_STEP(w10,74);
 w11 += V8_S0(w12) + w04 + V8_S1(w09); V8_STEP(w11,75);
 w12 += V8_S0(w13) + w05 + V8_S1(w10); V8_STEP(w12,76);
 w13 += V8_S0(w14) + w06 + V8_S1(w11); V8_STEP(w13,77);
 w14 += V8_S0(w15) + w07 + V8_S1(w12); V8_STEP(w14,78);
 w15 += V8_S0(w00) + w08 + V8_S1(w13); V8_STEP(w15,79);
#else
 // Keep this loop non-unrolled to cap generated code size and instruction-cache pressure.
 for(int group=1;group<5;group++){
  w00 += V8_S0(w01) + w09 + V8_S1(w14); V8_STEP(w00,group*16+0);
  w01 += V8_S0(w02) + w10 + V8_S1(w15); V8_STEP(w01,group*16+1);
  w02 += V8_S0(w03) + w11 + V8_S1(w00); V8_STEP(w02,group*16+2);
  w03 += V8_S0(w04) + w12 + V8_S1(w01); V8_STEP(w03,group*16+3);
  w04 += V8_S0(w05) + w13 + V8_S1(w02); V8_STEP(w04,group*16+4);
  w05 += V8_S0(w06) + w14 + V8_S1(w03); V8_STEP(w05,group*16+5);
  w06 += V8_S0(w07) + w15 + V8_S1(w04); V8_STEP(w06,group*16+6);
  w07 += V8_S0(w08) + w00 + V8_S1(w05); V8_STEP(w07,group*16+7);
  w08 += V8_S0(w09) + w01 + V8_S1(w06); V8_STEP(w08,group*16+8);
  w09 += V8_S0(w10) + w02 + V8_S1(w07); V8_STEP(w09,group*16+9);
  w10 += V8_S0(w11) + w03 + V8_S1(w08); V8_STEP(w10,group*16+10);
  w11 += V8_S0(w12) + w04 + V8_S1(w09); V8_STEP(w11,group*16+11);
  w12 += V8_S0(w13) + w05 + V8_S1(w10); V8_STEP(w12,group*16+12);
  w13 += V8_S0(w14) + w06 + V8_S1(w11); V8_STEP(w13,group*16+13);
  w14 += V8_S0(w15) + w07 + V8_S1(w12); V8_STEP(w14,group*16+14);
  w15 += V8_S0(w00) + w08 + V8_S1(w13); V8_STEP(w15,group*16+15);
 }
#endif
 words[0]=w00;
 words[1]=w01;
 words[2]=w02;
 words[3]=w03;
 words[4]=w04;
 words[5]=w05;
 words[6]=w06;
 words[7]=w07;
 words[8]=w08;
 words[9]=w09;
 words[10]=w10;
 words[11]=w11;
 words[12]=w12;
 words[13]=w13;
 words[14]=w14;
 words[15]=w15;
 state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;
 state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
#undef V8_STEP
#undef V8_S1
#undef V8_S0
#undef V11_CH
#undef V11_MAJ
}
