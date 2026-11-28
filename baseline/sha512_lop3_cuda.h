// V20.8: SASS-guided SHA-512 Ch/Maj using one LOP3 per 32-bit half.
// EXPERIMENT ONLY: CUDA 64-wallet KAT must pass before use.
// LOP3 truth tables: choose(x,y,z)=0xCA; majority(x,y,z)=0xE8.
#pragma once
#include <stdint.h>
#if defined(__CUDA_ARCH__)
HD DI uint64_t v208_sha_ch(uint64_t x,uint64_t y,uint64_t z){
 uint32_t lo,hi;
 asm("lop3.b32 %0, %1, %2, %3, 0xCA;" : "=r"(lo) : "r"((uint32_t)x),"r"((uint32_t)y),"r"((uint32_t)z));
 asm("lop3.b32 %0, %1, %2, %3, 0xCA;" : "=r"(hi) : "r"((uint32_t)(x>>32)),"r"((uint32_t)(y>>32)),"r"((uint32_t)(z>>32)));
 return (uint64_t(hi)<<32)|lo;
}
HD DI uint64_t v208_sha_maj(uint64_t x,uint64_t y,uint64_t z){
 uint32_t lo,hi;
 asm("lop3.b32 %0, %1, %2, %3, 0xE8;" : "=r"(lo) : "r"((uint32_t)x),"r"((uint32_t)y),"r"((uint32_t)z));
 asm("lop3.b32 %0, %1, %2, %3, 0xE8;" : "=r"(hi) : "r"((uint32_t)(x>>32)),"r"((uint32_t)(y>>32)),"r"((uint32_t)(z>>32)));
 return (uint64_t(hi)<<32)|lo;
}
#else
HD DI uint64_t v208_sha_ch(uint64_t x,uint64_t y,uint64_t z){return (x&y)^(~x&z);}
HD DI uint64_t v208_sha_maj(uint64_t x,uint64_t y,uint64_t z){return (x&y)^(x&z)^(y&z);}
#endif
