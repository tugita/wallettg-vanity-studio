// V12: SHA-512 state-word rotation without 7 register moves per round.
// Stage 0 reads original 16 words; subsequent stages advance the 16-word SHA-512 schedule.
// 80 rounds, 8-word final digest, no changes to PBKDF2 or hash semantics.
#pragma once
// Fail early if a pre-summed schedule is requested in an unsupported compile mode.
#if defined(V209_WK4) && defined(V209_WK8)
#error "Choose only one SHA-512 WK window size"
#endif
#if (defined(V209_WK4) || defined(V209_WK8)) && (!defined(V12_ROTATE8_FULL) || !defined(V12_SCHED_PRELOAD))
#error "V209 WK pipeline requires FULL and SCHED_PRELOAD"
#endif
// RTX 4060 Laptop (sm_89): the combination FULL + SHA_BOOLEAN compiled
// but failed the independent 64-vector GPU wallet selftest. Refuse compilation
// until the CUDA-only divergence is diagnosed, despite passing CPU vectors.
#if defined(__CUDACC__) && defined(V12_ROTATE8_FULL) && defined(V11_SHA_BOOLEAN)
#error "UNSAFE V12 SHA512 full+boolean CUDA mode: independent Ed25519 wallet selftest mismatch on sm_89. Use rotate8-full."
#endif
HD DI void compress512_rotate8(uint64_t* state, uint64_t words[16]) {
 uint64_t w00=words[0],w01=words[1],w02=words[2],w03=words[3];
 uint64_t w04=words[4],w05=words[5],w06=words[6],w07=words[7];
 uint64_t w08=words[8],w09=words[9],w10=words[10],w11=words[11];
 uint64_t w12=words[12],w13=words[13],w14=words[14],w15=words[15];
 uint64_t a=state[0],b=state[1],c=state[2],d=state[3];
 uint64_t e=state[4],f=state[5],g=state[6],h=state[7];
#if defined(V208_LOP3_CH)
#define V12_CH(x,y,z) v208_sha_ch((x),(y),(z))
#elif defined(V11_SHA_BOOLEAN)
#define V12_CH(x,y,z) ((z)^((x)&((y)^(z))))
#else
#define V12_CH(x,y,z) (((x)&(y))^(~(x)&(z)))
#endif
#if defined(V208_LOP3_MAJ)
#define V12_MAJ(x,y,z) v208_sha_maj((x),(y),(z))
#elif defined(V11_SHA_BOOLEAN)
#define V12_MAJ(x,y,z) (((x)&(y))^(((x)^(y))&(z)))
#else
#define V12_MAJ(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#endif
#define V12_S0(x) (ror64((x),1)^ror64((x),8)^((x)>>7))
#define V12_S1(x) (ror64((x),19)^ror64((x),61)^((x)>>6))
// The fourth and eighth parameters are overwritten in-place; the caller rotates their roles.
// V20.10: round-ILP experiments. All 80 SHA-512 rounds and padding unchanged.
#if defined(V210_T1_BALANCED)
#if defined(V210_T2_FIRST)
#define V12_STEP(A,B,C,D,E,F,G,H,WORD,INDEX) do { \
 const uint64_t _v12_t2=((ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C))); \
 const uint64_t _v12_t1=(((H)+(V12_CH((E),(F),(G)))) + ((SHA512K[(INDEX)])+((ror64((E),14)^ror64((E),18)^ror64((E),41)))) + (WORD)); \
 (D)+=_v12_t1; (H)=_v12_t1+_v12_t2; \
} while(0)
#else
#define V12_STEP(A,B,C,D,E,F,G,H,WORD,INDEX) do { \
 const uint64_t _v12_t1=(((H)+(V12_CH((E),(F),(G)))) + ((SHA512K[(INDEX)])+((ror64((E),14)^ror64((E),18)^ror64((E),41)))) + (WORD)); \
 const uint64_t _v12_t2=((ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C))); \
 (D)+=_v12_t1; (H)=_v12_t1+_v12_t2; \
} while(0)
#endif
#elif defined(V210_T1_CSA)
#if defined(V210_T2_FIRST)
#define V12_STEP(A,B,C,D,E,F,G,H,WORD,INDEX) do { \
 const uint64_t _v12_t2=((ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C))); \
 const uint64_t _v12_t1=(((((H)^((ror64((E),14)^ror64((E),18)^ror64((E),41)))^(V12_CH((E),(F),(G)))) + (((((H)&((ror64((E),14)^ror64((E),18)^ror64((E),41))))|(((H)|((ror64((E),14)^ror64((E),18)^ror64((E),41))))&(V12_CH((E),(F),(G)))))<<1))) + (SHA512K[(INDEX)]+(WORD)))); \
 (D)+=_v12_t1; (H)=_v12_t1+_v12_t2; \
} while(0)
#else
#define V12_STEP(A,B,C,D,E,F,G,H,WORD,INDEX) do { \
 const uint64_t _v12_t1=(((((H)^((ror64((E),14)^ror64((E),18)^ror64((E),41)))^(V12_CH((E),(F),(G)))) + (((((H)&((ror64((E),14)^ror64((E),18)^ror64((E),41))))|(((H)|((ror64((E),14)^ror64((E),18)^ror64((E),41))))&(V12_CH((E),(F),(G)))))<<1))) + (SHA512K[(INDEX)]+(WORD)))); \
 const uint64_t _v12_t2=((ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C))); \
 (D)+=_v12_t1; (H)=_v12_t1+_v12_t2; \
} while(0)
#endif
#elif defined(V210_T2_FIRST)
#define V12_STEP(A,B,C,D,E,F,G,H,WORD,INDEX) do { \
 const uint64_t _v12_t2=((ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C))); \
 const uint64_t _v12_t1=(H)+(ror64((E),14)^ror64((E),18)^ror64((E),41))+V12_CH((E),(F),(G))+SHA512K[(INDEX)]+(WORD); \
 (D)+=_v12_t1; (H)=_v12_t1+_v12_t2; \
} while(0)
#else
#define V12_STEP(A,B,C,D,E,F,G,H,WORD,INDEX) do { \
 const uint64_t _v12_t1=(H)+(ror64((E),14)^ror64((E),18)^ror64((E),41))+V12_CH((E),(F),(G))+SHA512K[(INDEX)]+(WORD); \
 const uint64_t _v12_t2=(ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C)); \
 (D)+=_v12_t1; (H)=_v12_t1+_v12_t2; \
} while(0)
#endif
#if defined(V209_WK4) || defined(V209_WK8)
#define V209_STEP(A,B,C,D,E,F,G,H,WK) do { \
 const uint64_t _v209_t1=(H)+(ror64((E),14)^ror64((E),18)^ror64((E),41))+V12_CH((E),(F),(G))+(WK); \
 const uint64_t _v209_t2=(ror64((A),28)^ror64((A),34)^ror64((A),39))+V12_MAJ((A),(B),(C)); \
 (D)+=_v209_t1; (H)=_v209_t1+_v209_t2; \
} while(0)
#endif
#if defined(V209_WK4) || defined(V209_WK8)
#if defined(V209_WK8)
 {
  const uint64_t v209_kw00=w00+SHA512K[0];
  const uint64_t v209_kw01=w01+SHA512K[1];
  const uint64_t v209_kw02=w02+SHA512K[2];
  const uint64_t v209_kw03=w03+SHA512K[3];
  const uint64_t v209_kw04=w04+SHA512K[4];
  const uint64_t v209_kw05=w05+SHA512K[5];
  const uint64_t v209_kw06=w06+SHA512K[6];
  const uint64_t v209_kw07=w07+SHA512K[7];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[8];
  const uint64_t v209_kw09=w09+SHA512K[9];
  const uint64_t v209_kw10=w10+SHA512K[10];
  const uint64_t v209_kw11=w11+SHA512K[11];
  const uint64_t v209_kw12=w12+SHA512K[12];
  const uint64_t v209_kw13=w13+SHA512K[13];
  const uint64_t v209_kw14=w14+SHA512K[14];
  const uint64_t v209_kw15=w15+SHA512K[15];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#else
 {
  const uint64_t v209_kw00=w00+SHA512K[0];
  const uint64_t v209_kw01=w01+SHA512K[1];
  const uint64_t v209_kw02=w02+SHA512K[2];
  const uint64_t v209_kw03=w03+SHA512K[3];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 }
 {
  const uint64_t v209_kw04=w04+SHA512K[4];
  const uint64_t v209_kw05=w05+SHA512K[5];
  const uint64_t v209_kw06=w06+SHA512K[6];
  const uint64_t v209_kw07=w07+SHA512K[7];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[8];
  const uint64_t v209_kw09=w09+SHA512K[9];
  const uint64_t v209_kw10=w10+SHA512K[10];
  const uint64_t v209_kw11=w11+SHA512K[11];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 }
 {
  const uint64_t v209_kw12=w12+SHA512K[12];
  const uint64_t v209_kw13=w13+SHA512K[13];
  const uint64_t v209_kw14=w14+SHA512K[14];
  const uint64_t v209_kw15=w15+SHA512K[15];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#endif
#else
 V12_STEP(a,b,c,d,e,f,g,h,w00,0*16+0);
 V12_STEP(h,a,b,c,d,e,f,g,w01,0*16+1);
 V12_STEP(g,h,a,b,c,d,e,f,w02,0*16+2);
 V12_STEP(f,g,h,a,b,c,d,e,w03,0*16+3);
 V12_STEP(e,f,g,h,a,b,c,d,w04,0*16+4);
 V12_STEP(d,e,f,g,h,a,b,c,w05,0*16+5);
 V12_STEP(c,d,e,f,g,h,a,b,w06,0*16+6);
 V12_STEP(b,c,d,e,f,g,h,a,w07,0*16+7);
 V12_STEP(a,b,c,d,e,f,g,h,w08,0*16+8);
 V12_STEP(h,a,b,c,d,e,f,g,w09,0*16+9);
 V12_STEP(g,h,a,b,c,d,e,f,w10,0*16+10);
 V12_STEP(f,g,h,a,b,c,d,e,w11,0*16+11);
 V12_STEP(e,f,g,h,a,b,c,d,w12,0*16+12);
 V12_STEP(d,e,f,g,h,a,b,c,w13,0*16+13);
 V12_STEP(c,d,e,f,g,h,a,b,w14,0*16+14);
 V12_STEP(b,c,d,e,f,g,h,a,w15,0*16+15);
#endif
#if defined(V12_ROTATE8_FULL)
#if defined(V12_SCHED_PRELOAD)
 w00 += V12_S0(w01)+w09+V12_S1(w14);
 w01 += V12_S0(w02)+w10+V12_S1(w15);
 w02 += V12_S0(w03)+w11+V12_S1(w00);
 w03 += V12_S0(w04)+w12+V12_S1(w01);
 w04 += V12_S0(w05)+w13+V12_S1(w02);
 w05 += V12_S0(w06)+w14+V12_S1(w03);
 w06 += V12_S0(w07)+w15+V12_S1(w04);
 w07 += V12_S0(w08)+w00+V12_S1(w05);
 w08 += V12_S0(w09)+w01+V12_S1(w06);
 w09 += V12_S0(w10)+w02+V12_S1(w07);
 w10 += V12_S0(w11)+w03+V12_S1(w08);
 w11 += V12_S0(w12)+w04+V12_S1(w09);
 w12 += V12_S0(w13)+w05+V12_S1(w10);
 w13 += V12_S0(w14)+w06+V12_S1(w11);
 w14 += V12_S0(w15)+w07+V12_S1(w12);
 w15 += V12_S0(w00)+w08+V12_S1(w13);
#if defined(V209_WK4) || defined(V209_WK8)
#if defined(V209_WK8)
 {
  const uint64_t v209_kw00=w00+SHA512K[16];
  const uint64_t v209_kw01=w01+SHA512K[17];
  const uint64_t v209_kw02=w02+SHA512K[18];
  const uint64_t v209_kw03=w03+SHA512K[19];
  const uint64_t v209_kw04=w04+SHA512K[20];
  const uint64_t v209_kw05=w05+SHA512K[21];
  const uint64_t v209_kw06=w06+SHA512K[22];
  const uint64_t v209_kw07=w07+SHA512K[23];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[24];
  const uint64_t v209_kw09=w09+SHA512K[25];
  const uint64_t v209_kw10=w10+SHA512K[26];
  const uint64_t v209_kw11=w11+SHA512K[27];
  const uint64_t v209_kw12=w12+SHA512K[28];
  const uint64_t v209_kw13=w13+SHA512K[29];
  const uint64_t v209_kw14=w14+SHA512K[30];
  const uint64_t v209_kw15=w15+SHA512K[31];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#else
 {
  const uint64_t v209_kw00=w00+SHA512K[16];
  const uint64_t v209_kw01=w01+SHA512K[17];
  const uint64_t v209_kw02=w02+SHA512K[18];
  const uint64_t v209_kw03=w03+SHA512K[19];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 }
 {
  const uint64_t v209_kw04=w04+SHA512K[20];
  const uint64_t v209_kw05=w05+SHA512K[21];
  const uint64_t v209_kw06=w06+SHA512K[22];
  const uint64_t v209_kw07=w07+SHA512K[23];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[24];
  const uint64_t v209_kw09=w09+SHA512K[25];
  const uint64_t v209_kw10=w10+SHA512K[26];
  const uint64_t v209_kw11=w11+SHA512K[27];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 }
 {
  const uint64_t v209_kw12=w12+SHA512K[28];
  const uint64_t v209_kw13=w13+SHA512K[29];
  const uint64_t v209_kw14=w14+SHA512K[30];
  const uint64_t v209_kw15=w15+SHA512K[31];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#endif
#else
 V12_STEP(a,b,c,d,e,f,g,h,w00,16);
 V12_STEP(h,a,b,c,d,e,f,g,w01,17);
 V12_STEP(g,h,a,b,c,d,e,f,w02,18);
 V12_STEP(f,g,h,a,b,c,d,e,w03,19);
 V12_STEP(e,f,g,h,a,b,c,d,w04,20);
 V12_STEP(d,e,f,g,h,a,b,c,w05,21);
 V12_STEP(c,d,e,f,g,h,a,b,w06,22);
 V12_STEP(b,c,d,e,f,g,h,a,w07,23);
 V12_STEP(a,b,c,d,e,f,g,h,w08,24);
 V12_STEP(h,a,b,c,d,e,f,g,w09,25);
 V12_STEP(g,h,a,b,c,d,e,f,w10,26);
 V12_STEP(f,g,h,a,b,c,d,e,w11,27);
 V12_STEP(e,f,g,h,a,b,c,d,w12,28);
 V12_STEP(d,e,f,g,h,a,b,c,w13,29);
 V12_STEP(c,d,e,f,g,h,a,b,w14,30);
 V12_STEP(b,c,d,e,f,g,h,a,w15,31);
#endif
#else
 w00 += V12_S0(w01)+w09+V12_S1(w14);  V12_STEP(a,b,c,d,e,f,g,h,w00,16);
 w01 += V12_S0(w02)+w10+V12_S1(w15);  V12_STEP(h,a,b,c,d,e,f,g,w01,17);
 w02 += V12_S0(w03)+w11+V12_S1(w00);  V12_STEP(g,h,a,b,c,d,e,f,w02,18);
 w03 += V12_S0(w04)+w12+V12_S1(w01);  V12_STEP(f,g,h,a,b,c,d,e,w03,19);
 w04 += V12_S0(w05)+w13+V12_S1(w02);  V12_STEP(e,f,g,h,a,b,c,d,w04,20);
 w05 += V12_S0(w06)+w14+V12_S1(w03);  V12_STEP(d,e,f,g,h,a,b,c,w05,21);
 w06 += V12_S0(w07)+w15+V12_S1(w04);  V12_STEP(c,d,e,f,g,h,a,b,w06,22);
 w07 += V12_S0(w08)+w00+V12_S1(w05);  V12_STEP(b,c,d,e,f,g,h,a,w07,23);
 w08 += V12_S0(w09)+w01+V12_S1(w06);  V12_STEP(a,b,c,d,e,f,g,h,w08,24);
 w09 += V12_S0(w10)+w02+V12_S1(w07);  V12_STEP(h,a,b,c,d,e,f,g,w09,25);
 w10 += V12_S0(w11)+w03+V12_S1(w08);  V12_STEP(g,h,a,b,c,d,e,f,w10,26);
 w11 += V12_S0(w12)+w04+V12_S1(w09);  V12_STEP(f,g,h,a,b,c,d,e,w11,27);
 w12 += V12_S0(w13)+w05+V12_S1(w10);  V12_STEP(e,f,g,h,a,b,c,d,w12,28);
 w13 += V12_S0(w14)+w06+V12_S1(w11);  V12_STEP(d,e,f,g,h,a,b,c,w13,29);
 w14 += V12_S0(w15)+w07+V12_S1(w12);  V12_STEP(c,d,e,f,g,h,a,b,w14,30);
 w15 += V12_S0(w00)+w08+V12_S1(w13);  V12_STEP(b,c,d,e,f,g,h,a,w15,31);
#endif
#if defined(V12_SCHED_PRELOAD)
 w00 += V12_S0(w01)+w09+V12_S1(w14);
 w01 += V12_S0(w02)+w10+V12_S1(w15);
 w02 += V12_S0(w03)+w11+V12_S1(w00);
 w03 += V12_S0(w04)+w12+V12_S1(w01);
 w04 += V12_S0(w05)+w13+V12_S1(w02);
 w05 += V12_S0(w06)+w14+V12_S1(w03);
 w06 += V12_S0(w07)+w15+V12_S1(w04);
 w07 += V12_S0(w08)+w00+V12_S1(w05);
 w08 += V12_S0(w09)+w01+V12_S1(w06);
 w09 += V12_S0(w10)+w02+V12_S1(w07);
 w10 += V12_S0(w11)+w03+V12_S1(w08);
 w11 += V12_S0(w12)+w04+V12_S1(w09);
 w12 += V12_S0(w13)+w05+V12_S1(w10);
 w13 += V12_S0(w14)+w06+V12_S1(w11);
 w14 += V12_S0(w15)+w07+V12_S1(w12);
 w15 += V12_S0(w00)+w08+V12_S1(w13);
#if defined(V209_WK4) || defined(V209_WK8)
#if defined(V209_WK8)
 {
  const uint64_t v209_kw00=w00+SHA512K[32];
  const uint64_t v209_kw01=w01+SHA512K[33];
  const uint64_t v209_kw02=w02+SHA512K[34];
  const uint64_t v209_kw03=w03+SHA512K[35];
  const uint64_t v209_kw04=w04+SHA512K[36];
  const uint64_t v209_kw05=w05+SHA512K[37];
  const uint64_t v209_kw06=w06+SHA512K[38];
  const uint64_t v209_kw07=w07+SHA512K[39];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[40];
  const uint64_t v209_kw09=w09+SHA512K[41];
  const uint64_t v209_kw10=w10+SHA512K[42];
  const uint64_t v209_kw11=w11+SHA512K[43];
  const uint64_t v209_kw12=w12+SHA512K[44];
  const uint64_t v209_kw13=w13+SHA512K[45];
  const uint64_t v209_kw14=w14+SHA512K[46];
  const uint64_t v209_kw15=w15+SHA512K[47];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#else
 {
  const uint64_t v209_kw00=w00+SHA512K[32];
  const uint64_t v209_kw01=w01+SHA512K[33];
  const uint64_t v209_kw02=w02+SHA512K[34];
  const uint64_t v209_kw03=w03+SHA512K[35];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 }
 {
  const uint64_t v209_kw04=w04+SHA512K[36];
  const uint64_t v209_kw05=w05+SHA512K[37];
  const uint64_t v209_kw06=w06+SHA512K[38];
  const uint64_t v209_kw07=w07+SHA512K[39];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[40];
  const uint64_t v209_kw09=w09+SHA512K[41];
  const uint64_t v209_kw10=w10+SHA512K[42];
  const uint64_t v209_kw11=w11+SHA512K[43];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 }
 {
  const uint64_t v209_kw12=w12+SHA512K[44];
  const uint64_t v209_kw13=w13+SHA512K[45];
  const uint64_t v209_kw14=w14+SHA512K[46];
  const uint64_t v209_kw15=w15+SHA512K[47];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#endif
#else
 V12_STEP(a,b,c,d,e,f,g,h,w00,32);
 V12_STEP(h,a,b,c,d,e,f,g,w01,33);
 V12_STEP(g,h,a,b,c,d,e,f,w02,34);
 V12_STEP(f,g,h,a,b,c,d,e,w03,35);
 V12_STEP(e,f,g,h,a,b,c,d,w04,36);
 V12_STEP(d,e,f,g,h,a,b,c,w05,37);
 V12_STEP(c,d,e,f,g,h,a,b,w06,38);
 V12_STEP(b,c,d,e,f,g,h,a,w07,39);
 V12_STEP(a,b,c,d,e,f,g,h,w08,40);
 V12_STEP(h,a,b,c,d,e,f,g,w09,41);
 V12_STEP(g,h,a,b,c,d,e,f,w10,42);
 V12_STEP(f,g,h,a,b,c,d,e,w11,43);
 V12_STEP(e,f,g,h,a,b,c,d,w12,44);
 V12_STEP(d,e,f,g,h,a,b,c,w13,45);
 V12_STEP(c,d,e,f,g,h,a,b,w14,46);
 V12_STEP(b,c,d,e,f,g,h,a,w15,47);
#endif
#else
 w00 += V12_S0(w01)+w09+V12_S1(w14);  V12_STEP(a,b,c,d,e,f,g,h,w00,32);
 w01 += V12_S0(w02)+w10+V12_S1(w15);  V12_STEP(h,a,b,c,d,e,f,g,w01,33);
 w02 += V12_S0(w03)+w11+V12_S1(w00);  V12_STEP(g,h,a,b,c,d,e,f,w02,34);
 w03 += V12_S0(w04)+w12+V12_S1(w01);  V12_STEP(f,g,h,a,b,c,d,e,w03,35);
 w04 += V12_S0(w05)+w13+V12_S1(w02);  V12_STEP(e,f,g,h,a,b,c,d,w04,36);
 w05 += V12_S0(w06)+w14+V12_S1(w03);  V12_STEP(d,e,f,g,h,a,b,c,w05,37);
 w06 += V12_S0(w07)+w15+V12_S1(w04);  V12_STEP(c,d,e,f,g,h,a,b,w06,38);
 w07 += V12_S0(w08)+w00+V12_S1(w05);  V12_STEP(b,c,d,e,f,g,h,a,w07,39);
 w08 += V12_S0(w09)+w01+V12_S1(w06);  V12_STEP(a,b,c,d,e,f,g,h,w08,40);
 w09 += V12_S0(w10)+w02+V12_S1(w07);  V12_STEP(h,a,b,c,d,e,f,g,w09,41);
 w10 += V12_S0(w11)+w03+V12_S1(w08);  V12_STEP(g,h,a,b,c,d,e,f,w10,42);
 w11 += V12_S0(w12)+w04+V12_S1(w09);  V12_STEP(f,g,h,a,b,c,d,e,w11,43);
 w12 += V12_S0(w13)+w05+V12_S1(w10);  V12_STEP(e,f,g,h,a,b,c,d,w12,44);
 w13 += V12_S0(w14)+w06+V12_S1(w11);  V12_STEP(d,e,f,g,h,a,b,c,w13,45);
 w14 += V12_S0(w15)+w07+V12_S1(w12);  V12_STEP(c,d,e,f,g,h,a,b,w14,46);
 w15 += V12_S0(w00)+w08+V12_S1(w13);  V12_STEP(b,c,d,e,f,g,h,a,w15,47);
#endif
#if defined(V12_SCHED_PRELOAD)
 w00 += V12_S0(w01)+w09+V12_S1(w14);
 w01 += V12_S0(w02)+w10+V12_S1(w15);
 w02 += V12_S0(w03)+w11+V12_S1(w00);
 w03 += V12_S0(w04)+w12+V12_S1(w01);
 w04 += V12_S0(w05)+w13+V12_S1(w02);
 w05 += V12_S0(w06)+w14+V12_S1(w03);
 w06 += V12_S0(w07)+w15+V12_S1(w04);
 w07 += V12_S0(w08)+w00+V12_S1(w05);
 w08 += V12_S0(w09)+w01+V12_S1(w06);
 w09 += V12_S0(w10)+w02+V12_S1(w07);
 w10 += V12_S0(w11)+w03+V12_S1(w08);
 w11 += V12_S0(w12)+w04+V12_S1(w09);
 w12 += V12_S0(w13)+w05+V12_S1(w10);
 w13 += V12_S0(w14)+w06+V12_S1(w11);
 w14 += V12_S0(w15)+w07+V12_S1(w12);
 w15 += V12_S0(w00)+w08+V12_S1(w13);
#if defined(V209_WK4) || defined(V209_WK8)
#if defined(V209_WK8)
 {
  const uint64_t v209_kw00=w00+SHA512K[48];
  const uint64_t v209_kw01=w01+SHA512K[49];
  const uint64_t v209_kw02=w02+SHA512K[50];
  const uint64_t v209_kw03=w03+SHA512K[51];
  const uint64_t v209_kw04=w04+SHA512K[52];
  const uint64_t v209_kw05=w05+SHA512K[53];
  const uint64_t v209_kw06=w06+SHA512K[54];
  const uint64_t v209_kw07=w07+SHA512K[55];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[56];
  const uint64_t v209_kw09=w09+SHA512K[57];
  const uint64_t v209_kw10=w10+SHA512K[58];
  const uint64_t v209_kw11=w11+SHA512K[59];
  const uint64_t v209_kw12=w12+SHA512K[60];
  const uint64_t v209_kw13=w13+SHA512K[61];
  const uint64_t v209_kw14=w14+SHA512K[62];
  const uint64_t v209_kw15=w15+SHA512K[63];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#else
 {
  const uint64_t v209_kw00=w00+SHA512K[48];
  const uint64_t v209_kw01=w01+SHA512K[49];
  const uint64_t v209_kw02=w02+SHA512K[50];
  const uint64_t v209_kw03=w03+SHA512K[51];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 }
 {
  const uint64_t v209_kw04=w04+SHA512K[52];
  const uint64_t v209_kw05=w05+SHA512K[53];
  const uint64_t v209_kw06=w06+SHA512K[54];
  const uint64_t v209_kw07=w07+SHA512K[55];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[56];
  const uint64_t v209_kw09=w09+SHA512K[57];
  const uint64_t v209_kw10=w10+SHA512K[58];
  const uint64_t v209_kw11=w11+SHA512K[59];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 }
 {
  const uint64_t v209_kw12=w12+SHA512K[60];
  const uint64_t v209_kw13=w13+SHA512K[61];
  const uint64_t v209_kw14=w14+SHA512K[62];
  const uint64_t v209_kw15=w15+SHA512K[63];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#endif
#else
 V12_STEP(a,b,c,d,e,f,g,h,w00,48);
 V12_STEP(h,a,b,c,d,e,f,g,w01,49);
 V12_STEP(g,h,a,b,c,d,e,f,w02,50);
 V12_STEP(f,g,h,a,b,c,d,e,w03,51);
 V12_STEP(e,f,g,h,a,b,c,d,w04,52);
 V12_STEP(d,e,f,g,h,a,b,c,w05,53);
 V12_STEP(c,d,e,f,g,h,a,b,w06,54);
 V12_STEP(b,c,d,e,f,g,h,a,w07,55);
 V12_STEP(a,b,c,d,e,f,g,h,w08,56);
 V12_STEP(h,a,b,c,d,e,f,g,w09,57);
 V12_STEP(g,h,a,b,c,d,e,f,w10,58);
 V12_STEP(f,g,h,a,b,c,d,e,w11,59);
 V12_STEP(e,f,g,h,a,b,c,d,w12,60);
 V12_STEP(d,e,f,g,h,a,b,c,w13,61);
 V12_STEP(c,d,e,f,g,h,a,b,w14,62);
 V12_STEP(b,c,d,e,f,g,h,a,w15,63);
#endif
#else
 w00 += V12_S0(w01)+w09+V12_S1(w14);  V12_STEP(a,b,c,d,e,f,g,h,w00,48);
 w01 += V12_S0(w02)+w10+V12_S1(w15);  V12_STEP(h,a,b,c,d,e,f,g,w01,49);
 w02 += V12_S0(w03)+w11+V12_S1(w00);  V12_STEP(g,h,a,b,c,d,e,f,w02,50);
 w03 += V12_S0(w04)+w12+V12_S1(w01);  V12_STEP(f,g,h,a,b,c,d,e,w03,51);
 w04 += V12_S0(w05)+w13+V12_S1(w02);  V12_STEP(e,f,g,h,a,b,c,d,w04,52);
 w05 += V12_S0(w06)+w14+V12_S1(w03);  V12_STEP(d,e,f,g,h,a,b,c,w05,53);
 w06 += V12_S0(w07)+w15+V12_S1(w04);  V12_STEP(c,d,e,f,g,h,a,b,w06,54);
 w07 += V12_S0(w08)+w00+V12_S1(w05);  V12_STEP(b,c,d,e,f,g,h,a,w07,55);
 w08 += V12_S0(w09)+w01+V12_S1(w06);  V12_STEP(a,b,c,d,e,f,g,h,w08,56);
 w09 += V12_S0(w10)+w02+V12_S1(w07);  V12_STEP(h,a,b,c,d,e,f,g,w09,57);
 w10 += V12_S0(w11)+w03+V12_S1(w08);  V12_STEP(g,h,a,b,c,d,e,f,w10,58);
 w11 += V12_S0(w12)+w04+V12_S1(w09);  V12_STEP(f,g,h,a,b,c,d,e,w11,59);
 w12 += V12_S0(w13)+w05+V12_S1(w10);  V12_STEP(e,f,g,h,a,b,c,d,w12,60);
 w13 += V12_S0(w14)+w06+V12_S1(w11);  V12_STEP(d,e,f,g,h,a,b,c,w13,61);
 w14 += V12_S0(w15)+w07+V12_S1(w12);  V12_STEP(c,d,e,f,g,h,a,b,w14,62);
 w15 += V12_S0(w00)+w08+V12_S1(w13);  V12_STEP(b,c,d,e,f,g,h,a,w15,63);
#endif
#if defined(V12_SCHED_PRELOAD)
 w00 += V12_S0(w01)+w09+V12_S1(w14);
 w01 += V12_S0(w02)+w10+V12_S1(w15);
 w02 += V12_S0(w03)+w11+V12_S1(w00);
 w03 += V12_S0(w04)+w12+V12_S1(w01);
 w04 += V12_S0(w05)+w13+V12_S1(w02);
 w05 += V12_S0(w06)+w14+V12_S1(w03);
 w06 += V12_S0(w07)+w15+V12_S1(w04);
 w07 += V12_S0(w08)+w00+V12_S1(w05);
 w08 += V12_S0(w09)+w01+V12_S1(w06);
 w09 += V12_S0(w10)+w02+V12_S1(w07);
 w10 += V12_S0(w11)+w03+V12_S1(w08);
 w11 += V12_S0(w12)+w04+V12_S1(w09);
 w12 += V12_S0(w13)+w05+V12_S1(w10);
 w13 += V12_S0(w14)+w06+V12_S1(w11);
 w14 += V12_S0(w15)+w07+V12_S1(w12);
 w15 += V12_S0(w00)+w08+V12_S1(w13);
#if defined(V209_WK4) || defined(V209_WK8)
#if defined(V209_WK8)
 {
  const uint64_t v209_kw00=w00+SHA512K[64];
  const uint64_t v209_kw01=w01+SHA512K[65];
  const uint64_t v209_kw02=w02+SHA512K[66];
  const uint64_t v209_kw03=w03+SHA512K[67];
  const uint64_t v209_kw04=w04+SHA512K[68];
  const uint64_t v209_kw05=w05+SHA512K[69];
  const uint64_t v209_kw06=w06+SHA512K[70];
  const uint64_t v209_kw07=w07+SHA512K[71];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[72];
  const uint64_t v209_kw09=w09+SHA512K[73];
  const uint64_t v209_kw10=w10+SHA512K[74];
  const uint64_t v209_kw11=w11+SHA512K[75];
  const uint64_t v209_kw12=w12+SHA512K[76];
  const uint64_t v209_kw13=w13+SHA512K[77];
  const uint64_t v209_kw14=w14+SHA512K[78];
  const uint64_t v209_kw15=w15+SHA512K[79];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#else
 {
  const uint64_t v209_kw00=w00+SHA512K[64];
  const uint64_t v209_kw01=w01+SHA512K[65];
  const uint64_t v209_kw02=w02+SHA512K[66];
  const uint64_t v209_kw03=w03+SHA512K[67];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw00);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw01);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw02);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw03);
 }
 {
  const uint64_t v209_kw04=w04+SHA512K[68];
  const uint64_t v209_kw05=w05+SHA512K[69];
  const uint64_t v209_kw06=w06+SHA512K[70];
  const uint64_t v209_kw07=w07+SHA512K[71];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw04);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw05);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw06);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw07);
 }
 {
  const uint64_t v209_kw08=w08+SHA512K[72];
  const uint64_t v209_kw09=w09+SHA512K[73];
  const uint64_t v209_kw10=w10+SHA512K[74];
  const uint64_t v209_kw11=w11+SHA512K[75];
 V209_STEP(a,b,c,d,e,f,g,h,v209_kw08);
 V209_STEP(h,a,b,c,d,e,f,g,v209_kw09);
 V209_STEP(g,h,a,b,c,d,e,f,v209_kw10);
 V209_STEP(f,g,h,a,b,c,d,e,v209_kw11);
 }
 {
  const uint64_t v209_kw12=w12+SHA512K[76];
  const uint64_t v209_kw13=w13+SHA512K[77];
  const uint64_t v209_kw14=w14+SHA512K[78];
  const uint64_t v209_kw15=w15+SHA512K[79];
 V209_STEP(e,f,g,h,a,b,c,d,v209_kw12);
 V209_STEP(d,e,f,g,h,a,b,c,v209_kw13);
 V209_STEP(c,d,e,f,g,h,a,b,v209_kw14);
 V209_STEP(b,c,d,e,f,g,h,a,v209_kw15);
 }
#endif
#else
 V12_STEP(a,b,c,d,e,f,g,h,w00,64);
 V12_STEP(h,a,b,c,d,e,f,g,w01,65);
 V12_STEP(g,h,a,b,c,d,e,f,w02,66);
 V12_STEP(f,g,h,a,b,c,d,e,w03,67);
 V12_STEP(e,f,g,h,a,b,c,d,w04,68);
 V12_STEP(d,e,f,g,h,a,b,c,w05,69);
 V12_STEP(c,d,e,f,g,h,a,b,w06,70);
 V12_STEP(b,c,d,e,f,g,h,a,w07,71);
 V12_STEP(a,b,c,d,e,f,g,h,w08,72);
 V12_STEP(h,a,b,c,d,e,f,g,w09,73);
 V12_STEP(g,h,a,b,c,d,e,f,w10,74);
 V12_STEP(f,g,h,a,b,c,d,e,w11,75);
 V12_STEP(e,f,g,h,a,b,c,d,w12,76);
 V12_STEP(d,e,f,g,h,a,b,c,w13,77);
 V12_STEP(c,d,e,f,g,h,a,b,w14,78);
 V12_STEP(b,c,d,e,f,g,h,a,w15,79);
#endif
#else
 w00 += V12_S0(w01)+w09+V12_S1(w14);  V12_STEP(a,b,c,d,e,f,g,h,w00,64);
 w01 += V12_S0(w02)+w10+V12_S1(w15);  V12_STEP(h,a,b,c,d,e,f,g,w01,65);
 w02 += V12_S0(w03)+w11+V12_S1(w00);  V12_STEP(g,h,a,b,c,d,e,f,w02,66);
 w03 += V12_S0(w04)+w12+V12_S1(w01);  V12_STEP(f,g,h,a,b,c,d,e,w03,67);
 w04 += V12_S0(w05)+w13+V12_S1(w02);  V12_STEP(e,f,g,h,a,b,c,d,w04,68);
 w05 += V12_S0(w06)+w14+V12_S1(w03);  V12_STEP(d,e,f,g,h,a,b,c,w05,69);
 w06 += V12_S0(w07)+w15+V12_S1(w04);  V12_STEP(c,d,e,f,g,h,a,b,w06,70);
 w07 += V12_S0(w08)+w00+V12_S1(w05);  V12_STEP(b,c,d,e,f,g,h,a,w07,71);
 w08 += V12_S0(w09)+w01+V12_S1(w06);  V12_STEP(a,b,c,d,e,f,g,h,w08,72);
 w09 += V12_S0(w10)+w02+V12_S1(w07);  V12_STEP(h,a,b,c,d,e,f,g,w09,73);
 w10 += V12_S0(w11)+w03+V12_S1(w08);  V12_STEP(g,h,a,b,c,d,e,f,w10,74);
 w11 += V12_S0(w12)+w04+V12_S1(w09);  V12_STEP(f,g,h,a,b,c,d,e,w11,75);
 w12 += V12_S0(w13)+w05+V12_S1(w10);  V12_STEP(e,f,g,h,a,b,c,d,w12,76);
 w13 += V12_S0(w14)+w06+V12_S1(w11);  V12_STEP(d,e,f,g,h,a,b,c,w13,77);
 w14 += V12_S0(w15)+w07+V12_S1(w12);  V12_STEP(c,d,e,f,g,h,a,b,w14,78);
 w15 += V12_S0(w00)+w08+V12_S1(w13);  V12_STEP(b,c,d,e,f,g,h,a,w15,79);
#endif
#else
 for(int group=1;group<5;group++){
#if defined(V12_SCHED_PRELOAD)
  w00 += V12_S0(w01)+w09+V12_S1(w14);
  w01 += V12_S0(w02)+w10+V12_S1(w15);
  w02 += V12_S0(w03)+w11+V12_S1(w00);
  w03 += V12_S0(w04)+w12+V12_S1(w01);
  w04 += V12_S0(w05)+w13+V12_S1(w02);
  w05 += V12_S0(w06)+w14+V12_S1(w03);
  w06 += V12_S0(w07)+w15+V12_S1(w04);
  w07 += V12_S0(w08)+w00+V12_S1(w05);
  w08 += V12_S0(w09)+w01+V12_S1(w06);
  w09 += V12_S0(w10)+w02+V12_S1(w07);
  w10 += V12_S0(w11)+w03+V12_S1(w08);
  w11 += V12_S0(w12)+w04+V12_S1(w09);
  w12 += V12_S0(w13)+w05+V12_S1(w10);
  w13 += V12_S0(w14)+w06+V12_S1(w11);
  w14 += V12_S0(w15)+w07+V12_S1(w12);
  w15 += V12_S0(w00)+w08+V12_S1(w13);
  V12_STEP(a,b,c,d,e,f,g,h,w00,group*16+0);
  V12_STEP(h,a,b,c,d,e,f,g,w01,group*16+1);
  V12_STEP(g,h,a,b,c,d,e,f,w02,group*16+2);
  V12_STEP(f,g,h,a,b,c,d,e,w03,group*16+3);
  V12_STEP(e,f,g,h,a,b,c,d,w04,group*16+4);
  V12_STEP(d,e,f,g,h,a,b,c,w05,group*16+5);
  V12_STEP(c,d,e,f,g,h,a,b,w06,group*16+6);
  V12_STEP(b,c,d,e,f,g,h,a,w07,group*16+7);
  V12_STEP(a,b,c,d,e,f,g,h,w08,group*16+8);
  V12_STEP(h,a,b,c,d,e,f,g,w09,group*16+9);
  V12_STEP(g,h,a,b,c,d,e,f,w10,group*16+10);
  V12_STEP(f,g,h,a,b,c,d,e,w11,group*16+11);
  V12_STEP(e,f,g,h,a,b,c,d,w12,group*16+12);
  V12_STEP(d,e,f,g,h,a,b,c,w13,group*16+13);
  V12_STEP(c,d,e,f,g,h,a,b,w14,group*16+14);
  V12_STEP(b,c,d,e,f,g,h,a,w15,group*16+15);
#else
  w00 += V12_S0(w01)+w09+V12_S1(w14);   V12_STEP(a,b,c,d,e,f,g,h,w00,group*16+0);
  w01 += V12_S0(w02)+w10+V12_S1(w15);   V12_STEP(h,a,b,c,d,e,f,g,w01,group*16+1);
  w02 += V12_S0(w03)+w11+V12_S1(w00);   V12_STEP(g,h,a,b,c,d,e,f,w02,group*16+2);
  w03 += V12_S0(w04)+w12+V12_S1(w01);   V12_STEP(f,g,h,a,b,c,d,e,w03,group*16+3);
  w04 += V12_S0(w05)+w13+V12_S1(w02);   V12_STEP(e,f,g,h,a,b,c,d,w04,group*16+4);
  w05 += V12_S0(w06)+w14+V12_S1(w03);   V12_STEP(d,e,f,g,h,a,b,c,w05,group*16+5);
  w06 += V12_S0(w07)+w15+V12_S1(w04);   V12_STEP(c,d,e,f,g,h,a,b,w06,group*16+6);
  w07 += V12_S0(w08)+w00+V12_S1(w05);   V12_STEP(b,c,d,e,f,g,h,a,w07,group*16+7);
  w08 += V12_S0(w09)+w01+V12_S1(w06);   V12_STEP(a,b,c,d,e,f,g,h,w08,group*16+8);
  w09 += V12_S0(w10)+w02+V12_S1(w07);   V12_STEP(h,a,b,c,d,e,f,g,w09,group*16+9);
  w10 += V12_S0(w11)+w03+V12_S1(w08);   V12_STEP(g,h,a,b,c,d,e,f,w10,group*16+10);
  w11 += V12_S0(w12)+w04+V12_S1(w09);   V12_STEP(f,g,h,a,b,c,d,e,w11,group*16+11);
  w12 += V12_S0(w13)+w05+V12_S1(w10);   V12_STEP(e,f,g,h,a,b,c,d,w12,group*16+12);
  w13 += V12_S0(w14)+w06+V12_S1(w11);   V12_STEP(d,e,f,g,h,a,b,c,w13,group*16+13);
  w14 += V12_S0(w15)+w07+V12_S1(w12);   V12_STEP(c,d,e,f,g,h,a,b,w14,group*16+14);
  w15 += V12_S0(w00)+w08+V12_S1(w13);   V12_STEP(b,c,d,e,f,g,h,a,w15,group*16+15);
#endif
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
 state[0]+=a;
 state[1]+=b;
 state[2]+=c;
 state[3]+=d;
 state[4]+=e;
 state[5]+=f;
 state[6]+=g;
 state[7]+=h;
#undef V12_STEP
#if defined(V209_WK4) || defined(V209_WK8)
#undef V209_STEP
#endif
#undef V12_S0
#undef V12_S1
#undef V12_CH
#undef V12_MAJ
}
