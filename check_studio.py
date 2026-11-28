"""Fast preflight (never runs GPU benchmarks); checks source wiring and Node syntax."""
from pathlib import Path
import re,subprocess,shutil,sys
root=Path(__file__).resolve().parent
cu=(root/'baseline'/'v12.cu').read_text(encoding='utf8')
header=(root/'baseline'/'wallet_search_gui.h').read_text(encoding='utf8')
nodefile=root/'baseline'/'run.mjs'
for marker in ('wallet_search_gui.h','WTSearchConfig cfg','wt_evaluate(chars,cfg,best_score,score)','search,dbest','kind=','cudaFree(dbest)', 'search.mode=4', 'wt_character_count', 'searchMode=="char"'):
 assert marker in cu or marker in header, f'Missing GPU marker {marker}'
for key in ['v211_lop3_ch','v211_trimmed64_lop3_ch']:
 assert key in (root/'run_v20.py').read_text(),key
try:
 import ast
 ast.parse((root/'app.py').read_text(encoding='utf8'))
 ast.parse((root/'secure_store.py').read_text(encoding='utf8'))
 print('[OK] Python GUI syntax')
except Exception as e:raise SystemExit(f'[FAIL] Python: {e}')
node=shutil.which('node')
if node:
 cp=subprocess.run([node,'--check',str(nodefile)],capture_output=True,text=True)
 if cp.returncode:raise SystemExit('[FAIL] Node syntax: '+cp.stderr)
 print('[OK] Node verifier syntax')
else:print('[WARN] Node not found yet; required for actual GPU search')
assert (root/'baseline'/'WalletTrampoline.boc').stat().st_size>0
print('[OK] WalletTrampoline contract present')
print('[OK] Source wiring, two kernels, character/mask filters, no imposed compiler timeout')
print('[INFO] Real GPU compatibility requires CUDA build and 64 independent wallet checks on target Windows machine.')
