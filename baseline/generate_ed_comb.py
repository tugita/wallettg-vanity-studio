#!/usr/bin/env python3
"""Build a deterministic Ed25519 fixed-base 32-position Niels table.

The table stores for position i the 8 positive multiples of [256**i]B.
Each entry: (Y-X, Y+X, 2*d*X*Y) in 16 little-endian 16-bit limbs.
It is PUBLIC DATA, not keys. It is checked against independent Ed25519
RFC vectors by regression.cpp and Node GPU selftest after compilation.
"""
from pathlib import Path
import hashlib

p = (1 << 255) - 19
d = (-121665 * pow(121666, p-2, p)) % p
bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202
by = 46316835694926478169428394003475163141307993866256225615783033603165251855960
I = (0, 1, 1, 0)
B = (bx, by, 1, bx * by % p)
assert (-bx * bx + by * by - 1 - d * bx * bx * by * by) % p == 0

def add(u, v):
    x1, y1, z1, t1 = u
    x2, y2, z2, t2 = v
    A = (y1 - x1) * (y2 - x2) % p
    B = (y1 + x1) * (y2 + x2) % p
    C = 2 * d * t1 * t2 % p
    D = 2 * z1 * z2 % p
    E = (B - A) % p
    F = (D - C) % p
    G = (D + C) % p
    H = (B + A) % p
    return E * F % p, G * H % p, F * G % p, E * H % p

def pack_16(x):
    x %= p
    assert x.bit_length() <= 255
    return [(x >> (16*i)) & 0xffff for i in range(16)]

def make_table():
    positions = []
    point = B
    for i in range(32):
        multiples=[]
        t=I
        for m in range(1,9):
            t=add(t,point)
            X,Y,Z,T=t
            zinv=pow(Z,p-2,p)
            x=X*zinv % p
            y=Y*zinv % p
            assert (-x*x + y*y - 1 - d*x*x*y*y)%p == 0
            niels=[pack_16(y-x),pack_16(y+x),pack_16(2*d*x*y)]
            multiples.append(niels)
        positions.append(multiples)
        for _ in range(8):point=add(point,point)
    return positions

tab=make_table()
out=['#pragma once', '// Ed25519 signed radix16 fixed-base comb, 32 positions * 8 points * 3 Niels coords.',
     '// Public constants generated from the RFC 8032 basepoint by generate_ed_comb.py.',
     '#include <stdint.h>', '#include "crypto_core.h"',
     'CONST_GPU uint16_t ED25519_BASE_NIELS_32X8[32][8][3][16] = {']
for pos in tab:
    out.append(' {')
    for point in pos:
        out.append('  {')
        for coord in point:
            out.append('   {'+','.join('0x%04x'%x for x in coord)+'},')
        out.append('  },')
    out.append(' },')
out.append('};')
path=Path(__file__).parent/'ed25519_comb_table.h'
path.write_text('\n'.join(out)+'\n',encoding='ascii')
assert len(tab)==32 and len(tab[0])==8
print(f'[ED COMB] {path.name}, {32*8*3*16*2} bytes device constant data, sha256={hashlib.sha256(path.read_bytes()).hexdigest()}')
