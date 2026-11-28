#!/usr/bin/env python3
"""Regenerate the V10 32-bit constant-time Comb Niels table from the V9 table."""
from pathlib import Path
import re

base = Path(__file__).resolve().parent
values = [int(v, 16) for v in re.findall(r"0x[0-9a-fA-F]+", (base / "ed25519_comb_table.h").read_text())]
assert len(values) == 32 * 8 * 3 * 16
packed = [values[k] | (values[k+1] << 16) for k in range(0, len(values), 2)]
lines = [
    "#pragma once",
    "// V10 constant-time packed Niels precomputation.",
    "// 32 positions x 8 digits x 3 coords x 8 packed pairs of 16-bit limbs.",
    "// Source: ed25519_comb_table.h. Generated without changing point coordinates.",
    '#include "crypto_core.h"',
    "CONST_GPU uint32_t ED25519_BASE_NIELS_PACKED[32][8][3][8] = {",
]
k = 0
for i in range(32):
    lines.append(" {")
    for t in range(8):
        lines.append("  {")
        for c in range(3):
            row = packed[k:k+8]
            k += 8
            lines.append("   {" + ",".join(f"0x{v:08x}U" for v in row) + "},")
        lines.append("  },")
    lines.append(" },")
lines.append("};")
(base / "ed25519_comb_packed.h").write_text("\n".join(lines) + "\n")
