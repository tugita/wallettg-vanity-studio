#!/usr/bin/env python3
"""V20 fixed64-HMAC CUDA screening; single-lane candidates only and independent GPU fingerprint checks."""
import argparse, concurrent.futures, csv, hashlib, json, os, pathlib, re, shutil, subprocess, sys, threading, time
from cpu_build import logical_cpu_count, free_ram_gb, make_plan, CompileGate, CPUWatch
ROOT=pathlib.Path(__file__).resolve().parent
BASE=ROOT/'baseline'
OUT=ROOT/'v20_builds'
CACHE=ROOT/'v20_cache'
REPORT=ROOT/'experiments'/'v20_results.csv'
FP='32651cb533174b82c7a69ae362edc261669ddeb3c768878221aaad3ecb1bad04'
PRINTLOCK=threading.Lock()
KEYLOCKS={}
KEYLOCKSGUARD=threading.Lock()
BUILDGATE=None
def info(*a):
 with PRINTLOCK: print(*a,flush=True)
# group, derive, global register cap, SHA schedule, Ed variant, benchmark Ed mode
CONFIGS={}
def add(name,*,sha32=False,ptxcarry=False,ptxshf=False,unroll16=False,preadd=True,cap=152,globalcap=0,sched=True,ed='lb3',mode='fused',block=128,prefilter=False,sha256ring=False,smem=False,ror32=False,altinvert=False,ilp=False,warp2=False,fixed64=False,padfold=False,unroll80=False):
 CONFIGS[name]=dict(sha32=sha32,ptxcarry=ptxcarry,ptxshf=ptxshf,unroll16=unroll16,ilp=ilp,preadd=preadd,cap=cap,globalcap=globalcap,sched=sched,ed=ed,mode=mode,block=block,prefilter=prefilter,sha256ring=sha256ring,smem=smem,ror32=ror32,altinvert=altinvert,warp2=warp2,fixed64=fixed64,padfold=padfold,unroll80=unroll80)
# Keep original LB3 as the only reference. All variants keep one thread per wallet.
add('v20_reference_lb3')
add('v20_independent_152')
add('v20_independent_0',cap=0)
add('v20_independent_unroll80',cap=0)
add('v20_independent_noinline',cap=152)
# V20.2: explicitly control input/output aliasing and CUDA inlining.
add('v202_reference_lb3')
add('v202_pingpong_152')
add('v202_pingpong_0',cap=0)
add('v202_hmac_noinline')
add('v202_entry_noinline')
# V20.3: only one SHA-512 helper's inline policy changes per experiment.
add('v203_reference_lb3')
add('v203_inline_152')
add('v203_block_noinline')
add('v203_u1_noinline')
add('v203_c64_noinline')
add('v203_entry_noinline')
add('v204_inline_152')
add('v204_mnemonic_noinline')
add('v204_slip_noinline')
add('v204_both_noinline')
add('v204_entry_noinline')
# V20.5: validated noinline SLIP-0010 production boundary + isolated experiments.
add('v205_reference_lb3')
add('v205_slip_noinline')
add('v205_entry_noinline')
add('v205_seed_copy')
add('v205_boundary_barrier')
# V20.6: replace legacy SLIP10 HMAC with V20-native SHA512/HMAC.
add('v206_reference_lb3')
add('v206_slip_noinline')
add('v206_native_slip_inline')
add('v206_native_slip_noinline')
# V20.7: SHA-512 round-group scheduling experiments. All independent engines
# retain native SLIP-0010 out-of-line (GPU-validated correctness boundary).
add('v207_reference_lb3')
add('v207_control_native')
add('v207_unroll2')
add('v207_unroll4')
add('v207_static64')
add('v207_staticblock')
add('v207_staticboth')
V207_CASES=['v207_reference_lb3','v207_control_native','v207_unroll2','v207_unroll4','v207_static64','v207_staticblock','v207_staticboth']
# V20.8: SASS-based optimization of the faster LB3 backend rather than V20 native.
# Test explicit PTX LOP3 Ch/Maj, 128/144 register targets, and fixed64 padding fold.
add('v208_reference_lb3')
add('v208_lop3_ch')
add('v208_lop3_maj')
add('v208_lop3_both')
add('v208_reg144',cap=144)
add('v208_reg128',cap=128)
add('v208_fixed64_padfold',fixed64=True,padfold=True)
add('v208_lop3_padfold',fixed64=True,padfold=True)
# V20.9: SASS-guided small-window pre-add of SHA512 K+W outside round dependency chain.
add('v209_reference_lb3')
add('v209_lop3_ch')
add('v209_wk4')
add('v209_wk8')
add('v209_wk4_lop3_ch')
add('v209_wk8_lop3_ch')
add('v209_wk4_nopreadd',preadd=False)
add('v209_wk8_nopreadd',preadd=False)
add('v209_schedule_interleave',sched=False)
add('v209_no_preadd',preadd=False)
add('v209_ror_funnel',ror32=True)
V209_CASES=['v209_reference_lb3','v209_lop3_ch','v209_wk4','v209_wk8','v209_wk4_lop3_ch','v209_wk8_lop3_ch','v209_wk4_nopreadd','v209_wk8_nopreadd','v209_schedule_interleave','v209_no_preadd','v209_ror_funnel']
# V20.10: SHA-512 round critical-path experiments: no prior W+K windows.
# Keep LB3 / explicit LOP3 CH controls for apples-to-apples comparison.
add('v210_reference_lb3')
add('v210_lop3_ch')
add('v210_t2first')
add('v210_balanced')
add('v210_balanced_t2first')
add('v210_balanced_lop3_ch')
add('v210_csa_t1')
V210_CASES=['v210_reference_lb3','v210_lop3_ch','v210_t2first','v210_balanced','v210_balanced_t2first','v210_balanced_lop3_ch','v210_csa_t1']
# V20.11: constant-folded fixed-size 64-byte HMAC SHA-512 compression.
add('v211_reference_lb3')
add('v211_lop3_ch')
add('v211_trimmed64')
add('v211_trimmed64_lop3_ch')
V211_CASES=['v211_reference_lb3','v211_lop3_ch','v211_trimmed64','v211_trimmed64_lop3_ch']
V208_CASES=['v208_reference_lb3','v208_lop3_ch','v208_lop3_maj','v208_lop3_both','v208_reg144','v208_reg128','v208_fixed64_padfold','v208_lop3_padfold']

V18_CASES=['v206_reference_lb3','v206_slip_noinline','v206_native_slip_inline','v206_native_slip_noinline']

def run(argv,cwd,log,timeout=3600,live=False,monitor=None):
 # Compilation passes timeout=None: NVCC runs until completion or manual Ctrl+C.
 # Ordinary selftests and benchmarks retain their separate safety watchdogs.
 if not live:
  with open(log,'w',encoding='utf-8',errors='replace') as output:
   proc=subprocess.Popen(argv,cwd=str(cwd),stdout=output,stderr=subprocess.STDOUT)
   try:
    rc=proc.wait(timeout=timeout) if timeout is not None else proc.wait()
   except subprocess.TimeoutExpired:
    if os.name=='nt':
     try:
      subprocess.run(['taskkill','/T','/F','/PID',str(proc.pid)],capture_output=True,timeout=12)
     except (OSError,subprocess.TimeoutExpired):pass
    if proc.poll() is None:proc.kill()
    proc.wait()
    raise RuntimeError(f'Compilation/process timed out after {timeout}s; log: {log}')
  output_text=pathlib.Path(log).read_text(encoding='utf-8',errors='replace')
  if rc:
   hints=[ln.strip() for ln in output_text.splitlines() if any(x in ln for x in ('error:','fatal error','FAILED','ptxas fatal','error C'))]
   raise RuntimeError(f'exit={rc}; see {log}; '+('; '.join(hints[-6:]) if hints else output_text[-1500:]))
  return output_text
 from collections import deque
 started=time.monotonic()
 tail=deque(maxlen=30)
 with open(log,'w',encoding='utf-8',errors='replace') as f:
  proc=subprocess.Popen(argv,cwd=str(cwd),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                        text=True,encoding='utf-8',errors='replace',bufsize=1)
  try:
   for line in proc.stdout:
    f.write(line);f.flush();tail.append(line)
    if live and (line.startswith(('[START]','[GPU]','[PROGRESS]','[TOTAL]','[FINISHED]','[SELFTEST]','[GPU_DIAG]','[VERIFIED]','[SEARCH]','[V201_PROBE','[V202_DERIVE','[V203_CUDA','[FAIL]'))):
     info('    '+line.rstrip())
    if time.monotonic()-started>timeout:
     proc.kill();raise RuntimeError('Timeout: '+str(log))
   rc=proc.wait(timeout=max(1,timeout-(time.monotonic()-started)))
  except BaseException:
   proc.kill();proc.wait();raise
 text=pathlib.Path(log).read_text(encoding='utf-8',errors='replace')
 if rc:
  diagnostics=[line.rstrip() for line in text.splitlines() if '[V201_PROBE FAIL]' in line or '[V201_PROBE PASSED]' in line or '[V202_DERIVE' in line or '[V203_CUDA' in line or 'CUDA SELFTEST' in line or '[FAIL]' in line]
  report=('; '.join(diagnostics))[-5000:] if diagnostics else ''.join(tail)[-1500:]
  raise RuntimeError(f'exit={rc}; see {log}; diagnostic: '+report)
 return text

# Telemetry reader runs only during the serial GPU benchmarks; nvidia-smi is optional.
class GPUWatch:
 def __init__(self,dir,name,interval=2.0):
  self.path=pathlib.Path(dir)/(name+'_gpu.csv');self.interval=interval
  self.stop=threading.Event();self.thread=None;self.samples=[]
  self.smi=shutil.which('nvidia-smi') or r'C:\Windows\System32\nvidia-smi.exe'
  if not pathlib.Path(self.smi).is_file() and not shutil.which(self.smi):self.smi=None
 def __enter__(self):
  if not self.smi:
   info('[GPU TELEMETRY] nvidia-smi not found, benchmark continues')
   return self
  self.thread=threading.Thread(target=self.loop,daemon=True);self.thread.start()
  return self
 def loop(self):
  hdr=['timestamp','util_gpu_percent','util_memory_percent','temp_C','power_W','clock_sm_MHz','clock_mem_MHz','memory_used_MiB','memory_total_MiB','pstate']
  with self.path.open('w',encoding='utf-8',newline='') as f:
   w=csv.writer(f);w.writerow(hdr)
   n=0
   while not self.stop.is_set():
    try:
     args=[self.smi,'--query-gpu=utilization.gpu,utilization.memory,temperature.gpu,power.draw,clocks.sm,clocks.mem,memory.used,memory.total,pstate','--format=csv,noheader,nounits']
     cp=subprocess.run(args,capture_output=True,text=True,timeout=6)
     if cp.returncode==0 and cp.stdout.strip():
      vals=next(csv.reader([cp.stdout.splitlines()[0]]))
      vals=[v.strip() for v in vals]
      if len(vals)==9:
       w.writerow([time.strftime('%Y-%m-%d %H:%M:%S'),*vals]);f.flush()
       self.samples.append(vals);n+=1
       if n%5==1:info(f'[GPU LIVE] load={vals[0]}% temp={vals[2]}C power={vals[3]}W SM={vals[4]}MHz VRAM={vals[6]}/{vals[7]}MiB {vals[8]}')
    except Exception as ex:
     if n==0:info('[GPU] telemetry warning:',str(ex)[:120])
    self.stop.wait(self.interval)
 def metrics(self):
  def nums(idx):
   out=[]
   for row in self.samples:
    try:out.append(float(row[idx]))
    except (ValueError,IndexError,TypeError):pass
   return out
  watts=nums(3);temperature=nums(2);clock=nums(4);load=nums(0)
  return dict(power_W=sum(watts)/len(watts) if watts else None,peak_temp_C=max(temperature) if temperature else None,sm_clock_MHz=sum(clock)/len(clock) if clock else None,load_pct=sum(load)/len(load) if load else None,sample_count=len(self.samples))
 def __exit__(self,*exc):
  self.stop.set()
  if self.thread:self.thread.join(timeout=8)
  if self.samples:
   for idx,label in [(0,'gpu load'),(2,'temp C'),(3,'power W'),(4,'SM MHz')]:
    try:
     vals=[float(row[idx]) for row in self.samples if row[idx] not in ('[Not Supported]','N/A')]
     if vals:info(f'[GPU SUMMARY] {label}: avg={sum(vals)/len(vals):.1f}, peak={max(vals):.1f}')
    except (ValueError,ZeroDivisionError):pass
  info('[GPU TELEMETRY FILE]',self.path)

def base_flags(c):
 if (c['padfold'] or c['unroll80']) and not c['fixed64']:raise ValueError('fixed64 required')
 flags=['-DV7_SPECIAL_U1','-DV9_ED_COMB','-DV12_ROTATE8','-DV12_ROTATE8_FULL']
 if c['ed']!='unpacked':flags+=['-DV10_PACKED_NIELS']
 if c['ed']=='karatsuba':flags+=['-DV11_GF_KARATSUBA']
 if c['ed']=='lb3':flags+=['-DV10_ED_LB3']
 if c['ilp']:flags+=['-DV170_ILP2']
 if c['sched']:flags+=['-DV12_SCHED_PRELOAD']
 if c['cap']:flags+=['-D'+('V173_ILP2_REG_ATTR' if c['ilp'] else 'V173_SOLO_REG_ATTR')+f'=__maxnreg__({c["cap"]})']
 if c['ed'] in ('r192','r160'):flags+=[f'-DV174_ED_REG_ATTR=__maxnreg__({c["ed"][1:]})']
 if c['prefilter']:flags+=['-DV10_TON_PREFILTER','-DV176_TON_PREFILTER20']
 if c['sha256ring']:flags+=['-DV10_SHA256_RING']
 if c['globalcap']:flags+=['-maxrregcount='+str(c['globalcap'])]
 if c['ror32']:flags+=['-DV8_FUNNEL_ROR']
 if c['altinvert']:flags+=['-DV6_BASELINE_INVERT']
 if c['smem']:flags+=['-DV18_SMEM_SPILLING']
 if c['sha32']:flags+=['-DV19_SHA32']
 if c['ptxcarry']:flags+=['-DV191_PTX_CARRY']
 if c['ptxshf']:flags+=['-DV191_PTX_SHF']
 if c['unroll16']:flags+=['-DV191_UNROLL16']
 if c['warp2']:flags+=['-DV192_WARP2_PBKDF2']
 if c['fixed64']:flags+=['-DV11_FIXED64']
 if c['padfold']:flags+=['-DV169_PAD_FOLD']
 if c['unroll80']:flags+=['-DV11_FIXED64_UNROLL80']
 return flags

def prepare():
 # All variants reference the same immutable dependencies. No npm install for every variant.
 if not (BASE/'node_modules').exists():
  npm=shutil.which('npm.cmd' if os.name=='nt' else 'npm')
  if not npm:raise RuntimeError('npm missing')
  info('[PREPARE] npm install ONCE')
  run([npm,'install','--no-audit','--no-fund','--ignore-scripts'],BASE,ROOT/'npm_once.log',600)
 if not (BASE/'bip39_wordlist.h').exists():
  node=shutil.which('node.exe' if os.name=='nt' else 'node')
  if not node:raise RuntimeError('node missing')
  run([node,'generate_wordlist.mjs'],BASE,ROOT/'wordlist_once.log',120)

def input_digest(config,flags,args):
 h=hashlib.sha256()
 for f in sorted(BASE.iterdir()):
  if f.suffix.lower() in ('.cu','.h','.hpp','.cuh','.cpp','.json','.mjs') and f.is_file():
   h.update(f.name.encode());h.update(f.read_bytes())
 # V20 headers live in a subdirectory. Hash them too, or CUDA cache might
 # silently reuse a stale executable after a SHA512/SLIP10 implementation edit.
 for f in sorted((BASE/'v20').rglob('*')):
  if f.is_file() and f.suffix.lower() in ('.h','.hpp','.cuh','.cpp'):
   h.update(str(f.relative_to(BASE)).encode());h.update(f.read_bytes())
 h.update((ROOT/'v165_step.txt').read_bytes());h.update((ROOT/'v165_preadd_step.txt').read_bytes())
 for f in sorted((BASE/'v20').glob('*')):h.update(f.name.encode()+f.read_bytes())
 h.update(json.dumps({'flags':flags,'arch':args.arch,'nvcc_threads':args.nvcc_threads,'split_compile':args.split_compile,'nvcc':args.nvcc},sort_keys=True).encode())
 return h.hexdigest()

def modify_source(target,c):
 source=target/'v12.cu'
 s=source.read_text(encoding='utf-8')
 if c['smem']:
  # ptxas enables spilling to on-chip shared memory. CUDA 13 feature; failure is reported as COMPILE_FAILED.
  s=s.replace(' int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);', ' int i=(int)(blockIdx.x*blockDim.x+threadIdx.x);')
  anchor='__global__ V8_DERIVE_BOUND V173_SOLO_REG_ATTR void derive_kernel('
  if s.count(anchor)!=1:raise RuntimeError('Cannot locate derive kernel for shared-memory-spill patch')
  # Inserts pragma in the kernel body; no changes to cryptographic function.
  at=s.index('{',s.index(anchor))
  s=s[:at+1]+'\n#if defined(V18_SMEM_SPILLING) && defined(__CUDA_ARCH__)\n asm volatile(".pragma \"enable_smem_spilling\";");\n#endif\n'+s[at+1:]

 if 'V174_ED_REG_ATTR' not in s:
  anchor='__global__ V10_ED_BOUND void ed_kernel('
  if s.count(anchor)!=1:raise RuntimeError('Cannot locate Ed25519 kernel')
  s=s.replace(anchor,'#ifndef V174_ED_REG_ATTR\n#define V174_ED_REG_ATTR\n#endif\n__global__ V10_ED_BOUND V174_ED_REG_ATTR void ed_kernel(',1)
  anchor='__global__ V10_ED_BOUND void ed_group_kernel('
  if s.count(anchor)!=1:raise RuntimeError('Cannot locate Ed25519 split kernel')
  s=s.replace(anchor,'__global__ V10_ED_BOUND V174_ED_REG_ATTR void ed_group_kernel(',1)
  source.write_text(s,encoding='utf-8')
 if c['preadd']:
  f=target/'sha512_rotate8.h'
  old=(ROOT/'v165_step.txt').read_text(encoding='utf-8')
  new=(ROOT/'v165_preadd_step.txt').read_text(encoding='utf-8')
  s=f.read_text(encoding='utf-8')
  if s.count(old)!=1:raise RuntimeError('SHA512 V12_STEP signature mismatch')
  f.write_text(s.replace(old,new,1),encoding='utf-8')

def copy_project(dest):
 if dest.exists():shutil.rmtree(dest)
 def skip(path,names):
  return [x for x in names if x in ('node_modules','.git','v12_results') or x.endswith(('.exe','.obj','.exp','.lib','.pdb'))]
 shutil.copytree(BASE,dest,ignore=skip)
 src=BASE/'node_modules';dst=dest/'node_modules'
 # NTFS directory junction saves a full copy of node_modules for each build.
 if os.name=='nt':
  result=subprocess.run(['cmd','/d','/c','mklink','/J',str(dst),str(src)],capture_output=True,text=True)
  if result.returncode:shutil.copytree(src,dst)
 else:dst.symlink_to(src,target_is_directory=True)

def get_kernel_stats(log,kernel):
 hits=[]
 parts=list(re.finditer(r'Function properties for\s+([^\r\n]+)',log,re.I))
 for i,m in enumerate(parts):
  if kernel not in m.group(1):continue
  tail=log[m.end():parts[i+1].start() if i+1<len(parts) else len(log)]
  a=re.search(r'(\d+) bytes stack frame,\s*(\d+) bytes spill stores,\s*(\d+) bytes spill loads',tail)
  b=re.search(r'Used (\d+) registers',tail)
  if a and b:hits.append(dict(stack=int(a[1]),stores=int(a[2]),loads=int(a[3]),regs=int(b[1])))
 return hits[-1] if hits else {}

def compile_one(name,c,args,nvcc,vcvars):
 flags=base_flags(c)
 if name.startswith(('v207_','v208_','v209_','v210_','v211_')):flags.append('-lineinfo')
 if name.startswith('v20_independent') or (name.startswith('v202_') and name != 'v202_reference_lb3') or (name.startswith('v203_') and name != 'v203_reference_lb3') or name.startswith('v204_') or (name.startswith('v205_') and name!='v205_reference_lb3') or (name.startswith('v206_') and name!='v206_reference_lb3') or (name.startswith('v207_') and name!='v207_reference_lb3'):
  flags.append('-DV20_ENGINE')
  if name.endswith('unroll80'):flags.append('-DV20_UNROLL80')
  if name in ('v20_independent_noinline','v202_entry_noinline'):flags.append('-DV20_NOINLINE_ENTRY')
  if name.startswith('v202_pingpong'):flags.append('-DV202_PINGPONG')
  if name=='v202_hmac_noinline':flags.append('-DV202_NOINLINE_HMAC')
  if name=='v203_block_noinline':flags.append('-DV203_NOINLINE_COMPRESSBLOCK')
  if name=='v203_u1_noinline':flags.append('-DV203_NOINLINE_U1')
  if name=='v203_c64_noinline':flags.append('-DV203_NOINLINE_COMPRESS64')
  if name=='v203_entry_noinline':flags.append('-DV20_NOINLINE_ENTRY')
  if name=='v204_entry_noinline':flags.append('-DV20_NOINLINE_ENTRY')
  if name in ('v204_mnemonic_noinline','v204_both_noinline'):flags.append('-DV204_NOINLINE_MNEMONIC')
  if name in ('v204_slip_noinline','v204_both_noinline'):flags.append('-DV204_NOINLINE_SLIP')
  if name=='v205_slip_noinline':flags.append('-DV204_NOINLINE_SLIP')
  if name=='v205_entry_noinline':flags.append('-DV20_NOINLINE_ENTRY')
  if name=='v205_seed_copy':flags.append('-DV205_SEED_COPY')
  if name=='v205_boundary_barrier':flags.append('-DV205_BOUNDARY_BARRIER')
  if name=='v206_slip_noinline':flags.append('-DV204_NOINLINE_SLIP')
  if name in ('v206_native_slip_inline','v206_native_slip_noinline'):flags.append('-DV206_NATIVE_SLIP')
  if name=='v206_native_slip_noinline':flags.append('-DV206_SLIP_NOINLINE')
  if name.startswith('v207_') and name!='v207_reference_lb3':
   flags+=['-DV206_NATIVE_SLIP','-DV206_SLIP_NOINLINE']
  if name=='v207_unroll2':flags.append('-DV207_UNROLL2')
  if name=='v207_unroll4':flags.append('-DV207_UNROLL4')
  if name in ('v207_static64','v207_staticboth'):flags.append('-DV207_STATIC64')
  if name in ('v207_staticblock','v207_staticboth'):flags.append('-DV207_STATICBLOCK')
 if name in ('v210_balanced','v210_balanced_t2first','v210_balanced_lop3_ch'):flags.append('-DV210_T1_BALANCED')
 if name=='v210_csa_t1':flags.append('-DV210_T1_CSA')
 if name in ('v210_t2first','v210_balanced_t2first'):flags.append('-DV210_T2_FIRST')
 if name in ('v209_wk4','v209_wk4_lop3_ch','v209_wk4_nopreadd'):flags.append('-DV209_WK4')
 if name in ('v209_wk8','v209_wk8_lop3_ch','v209_wk8_nopreadd'):flags.append('-DV209_WK8')
 if name in ('v208_lop3_ch','v208_lop3_both','v208_lop3_padfold','v209_lop3_ch','v210_lop3_ch','v210_balanced_lop3_ch','v211_lop3_ch','v209_wk4_lop3_ch','v209_wk8_lop3_ch'):flags.append('-DV208_LOP3_CH')
 if name in ('v208_lop3_maj','v208_lop3_both','v208_lop3_padfold'):flags.append('-DV208_LOP3_MAJ')
 if name in ('v211_trimmed64','v211_trimmed64_lop3_ch'):flags.append('-DV211_TRIM64')
 if name=='v211_trimmed64_lop3_ch':flags.extend(['-DV211_TRIM64_LOP3','-DV208_LOP3_CH'])
 key=input_digest(c,flags,args)
 with KEYLOCKSGUARD:
  lock=KEYLOCKS.setdefault(key,threading.Lock())
 with lock:
  return compile_locked(name,c,args,nvcc,vcvars,key,flags)

def compile_locked(name,c,args,nvcc,vcvars,key,flags):
 dest=OUT/name
 manifest=dest/'v20_build.json'
 if args.resume and manifest.is_file() and (dest/'v12.exe').is_file():
  try:
   d=json.loads(manifest.read_text(encoding='utf-8'))
   if d['key']==key:
    info('[CACHE HIT]',name);return dict(ok=True,dir=dest,stats=d['stats'],flags=flags,cached=True)
  except Exception:pass
 try:
  shared=CACHE/key
  if args.resume and (shared/'v12.exe').is_file() and (shared/'v20_build.json').is_file():
   cached=json.loads((shared/'v20_build.json').read_text(encoding='utf-8'))
   if cached.get('key')==key:
    copy_project(dest);modify_source(dest,c)
    shutil.copy2(shared/'v12.exe',dest/'v12.exe')
    shutil.copy2(shared/'v20_build.json',manifest)
    if (shared/'compile.log').is_file():shutil.copy2(shared/'compile.log',dest/'compile.log')
    info('[SHARED CACHE HIT]',name)
    return dict(ok=True,dir=dest,stats=cached['stats'],flags=flags,cached=True)
  info('[COMPILE]',name)
  copy_project(dest)
  modify_source(dest,c)
  cmd=[nvcc,'-O3','-std=c++17',f'-arch={args.arch}',f'--split-compile={args.split_compile}',f'--threads={args.nvcc_threads}','-Xptxas=-v',*flags,'v12.cu','bcrypt.lib','-o','v12.exe']
  if os.name=='nt':
   quoted=subprocess.list2cmdline(cmd)
   bat=dest/'compile_v20.cmd'
   bat.write_text('@echo off\r\ncall "'+str(vcvars)+'" >nul\r\nif errorlevel 1 exit /b 1\r\n'+quoted+'\r\nexit /b %errorlevel%\r\n',encoding='utf-8')
   cmd=['cmd','/d','/c',str(bat)]
  with BUILDGATE:
   output=run(cmd,dest,dest/'compile.log',None)
  stats={'derive':get_kernel_stats(output,'derive_finish_warp2_kernel' if c['warp2'] else ('derive_ilp2_kernel' if c['ilp'] else 'derive_kernel')),
         'prep':get_kernel_stats(output,'derive_prepare_warp2_kernel') if c['warp2'] else {},
         'ed':get_kernel_stats(output,'ed_kernel'),
         'ed_group':get_kernel_stats(output,'ed_group_kernel')}
  if c['cap'] and not c['warp2'] and stats['derive'] and stats['derive']['regs']>c['cap']:raise RuntimeError('derive register cap was ignored')
  manifest.write_text(json.dumps({'key':key,'stats':stats,'flags':flags,'time':time.time()},indent=2),encoding='utf-8')
  shared.mkdir(parents=True,exist_ok=True)
  shutil.copy2(dest/'v12.exe',shared/'v12.exe')
  shutil.copy2(manifest,shared/'v20_build.json')
  shutil.copy2(dest/'compile.log',shared/'compile.log')
  info('[BUILT]',name,'derive',stats['derive'],'ed',stats['ed'])
  return dict(ok=True,dir=dest,stats=stats,flags=flags,cached=False)
 except Exception as exc:
  info('[COMPILE FAILED]',name,exc)
  return dict(ok=False,error=str(exc),dir=dest,flags=flags,stats={})

def main():
 ap=argparse.ArgumentParser(description='V20.11: fixed 64-byte HMAC SHA512 math specialization')
 ap.add_argument('--cases',nargs='+',choices=list(CONFIGS),default=V211_CASES)
 ap.add_argument('--jobs',type=int,default=0,help='0=auto; otherwise force parallel compiler count')
 ap.add_argument('--nvcc-threads',type=int,default=0,help='0=auto: distribute logical CPU threads among parallel NVCC processes')
 ap.add_argument('--split-compile',type=int,default=0,help='0=auto: parallel PTX compilation within a CUDA translation unit')
 ap.add_argument('--arch',default='sm_89')
 ap.add_argument('--keys',type=int,default=5_000_000)
 ap.add_argument('--repeats',type=int,default=1,help='full GPU benchmark repeats per case')
 ap.add_argument('--gpu-interval',type=float,default=2.0)
 ap.add_argument('--quick',action='store_true',help='Short smoke benchmark: 65536 keys per case (full 64-vector selftest still runs)')
 ap.add_argument('--selftest-only',action='store_true',help='Compile and run cryptographic checks only; no benchmark workload')
 ap.add_argument('--batch',type=int,default=65536)
 ap.add_argument('--streams',type=int,choices=(1,2),default=2)
 ap.add_argument('--only-compile',action='store_true')
 ap.add_argument('--only-bench',action='store_true')
 ap.add_argument('--no-resume',dest='resume',action='store_false',default=True)
 # Compiler has no automatic timeout; Ctrl+C is the only manual interruption.
 ap.add_argument('--cpu-plan-only',action='store_true',help='Print automatic CPU/RAM plan without CUDA or Node dependencies')
 ap.add_argument('--build-reserve-gb',type=float,default=1.25,help='RAM to leave free when starting additional NVCC jobs')
 ap.add_argument('--ram-per-nvcc-gb',type=float,default=2.1,help='Conservative RAM estimate per active NVCC compilation')
 ap.add_argument('--max-threads-per-nvcc',type=int,default=8,help='Automatic thread upper bound for each NVCC process')
 ap.add_argument('--cpu-monitor',action='store_true',help='Opt in to repeated CPU BUILD LIVE messages (normally disabled)')
 ap.add_argument('--no-cpu-monitor',dest='cpu_monitor',action='store_false',help='Quiet build (default)')
 ap.set_defaults(cpu_monitor=False)
 ap.add_argument('--nvcc',default=os.environ.get('NVCC') or shutil.which('nvcc') or r'C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA\v13.4\bin\nvcc.exe')
 args=ap.parse_args()
 if args.quick:args.keys=65_536
 if args.gpu_interval<0.5:ap.error('gpu interval must be >= 0.5')
 if not re.fullmatch(r'sm_\d+',args.arch):ap.error('invalid arch')
 if (args.repeats<1 or args.jobs<0 or args.nvcc_threads<0 or args.split_compile<0 or
     args.keys<1 or args.batch<1 or args.ram_per_nvcc_gb<=0 or args.build_reserve_gb<0 or
     args.max_threads_per_nvcc<1):ap.error('invalid parameter')
 plan=make_plan(logical_cpu_count(),free_ram_gb(),len(args.cases),
                requested_jobs=args.jobs,requested_threads=args.nvcc_threads,
                requested_split=args.split_compile,reserve_gb=args.build_reserve_gb,
                ram_per_job_gb=args.ram_per_nvcc_gb,max_threads_per_job=args.max_threads_per_nvcc)
 info(plan.describe())
 args.jobs=plan.jobs
 args.nvcc_threads=plan.nvcc_threads
 args.split_compile=plan.split_compile
 if args.cpu_plan_only:
  return
 if not shutil.which('node.exe' if os.name=='nt' else 'node'):raise RuntimeError('Node.js missing')
 nvcc=args.nvcc
 if not args.only_bench and not pathlib.Path(nvcc).exists() and not shutil.which(nvcc):raise RuntimeError('NVCC missing')
 vcvars=pathlib.Path(os.environ.get('V15_VCVARS',r'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'))
 if os.name=='nt' and not args.only_bench and not vcvars.is_file():raise RuntimeError('Set V15_VCVARS to vcvars64.bat')
 OUT.mkdir(exist_ok=True);CACHE.mkdir(exist_ok=True);REPORT.parent.mkdir(exist_ok=True)
 if not args.only_bench:prepare()
 jobs=plan.jobs
 global BUILDGATE
 BUILDGATE=CompileGate(plan,info)
 results={}
 failures=0
 if not args.only_bench:
  with CPUWatch(info,BUILDGATE) if args.cpu_monitor else __import__('contextlib').nullcontext():
   with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
    tasks={executor.submit(compile_one,name,CONFIGS[name],args,nvcc,vcvars):name for name in args.cases}
    for future in concurrent.futures.as_completed(tasks):results[tasks[future]]=future.result()
 else:
  for name in args.cases:
   d=OUT/name;results[name]=dict(ok=(d/'v12.exe').exists(),dir=d,stats={},flags=[],error='compiled executable missing')
 columns=['name','status','overall_per_s','seconds','derive_ms','ed_ms','ton_ms','derive_regs','derive_spill_stores','derive_spill_loads','prep_regs','prep_spill_stores','prep_spill_loads','ed_regs','ed_spill_stores','ed_spill_loads','ed_mode','repeat_speeds','median_per_s','mean_per_s','mean_power_W','peak_temp_C','wallets_per_joule','source','error']
 with REPORT.open('w',encoding='utf-8',newline='') as f:
  w=csv.DictWriter(f,fieldnames=columns);w.writeheader()
  for name in args.cases:
   c=CONFIGS[name];r=results[name];s=r['stats']
   row=dict(name=name,status='COMPILE_FAILED',ed_mode=c['mode'],source=str(r['dir']),error=r.get('error',''))
   if r['ok']:
    x=s.get('derive',{});y=s.get('ed',{}) if c['mode']=='fused' else s.get('ed_group',{})
    row.update(derive_regs=x.get('regs',''),derive_spill_stores=x.get('stores',''),derive_spill_loads=x.get('loads',''),prep_regs=s.get('prep',{}).get('regs',''),prep_spill_stores=s.get('prep',{}).get('stores',''),prep_spill_loads=s.get('prep',{}).get('loads',''),ed_regs=y.get('regs',''),ed_spill_stores=y.get('stores',''),ed_spill_loads=y.get('loads',''))
    if args.only_compile:row['status']='BUILT'
    else:
     try:
      d=r['dir'];info('[GPU SELFTEST]',name)
      val=run([shutil.which('node.exe' if os.name=='nt' else 'node'),'run.mjs','--selftest','--selftest-count','64','--ed-mode',c['mode']],d,d/'selftest_v20.log',500,live=True)
      if f'[SELFTEST FINGERPRINT] sha256={FP} vectors=64' not in val or '[SELFTEST PASSED] 64' not in val:raise RuntimeError('64-vector fingerprint mismatch')
      if args.selftest_only:
       row['status']='SELFTEST_PASSED'
       info('[GPU SELFTEST PASSED]',name,'64 independently verified wallets; no speed measured')
      else:
       series=[];energies=[];temps=[];gpu_metrics=[]
       for repeat in range(1,args.repeats+1):
        info('[GPU BENCH]',name,f'repeat {repeat}/{args.repeats}','mode',c['mode'],'keys',args.keys,'suffix TUGITA','block',c['block'],'streams',args.streams)
        with GPUWatch(d,f'benchmark_v20_run{repeat}',args.gpu_interval) as watch:
         bench=run([shutil.which('node.exe' if os.name=='nt' else 'node'),'run.mjs','--suffix','TUGITA','--keys',str(args.keys),'--batch',str(args.batch),'--block',str(c['block']),'--streams',str(args.streams),'--ed-mode',c['mode']],d,d/f'benchmark_v20_run{repeat}.log',4800,live=True)
        m=re.search(r'\[TOTAL\].*?seconds=([\d.]+).*?overall_per_s=([\d.]+).*?pbkdf2_slip_gpu_ms=([\d.]+).*?ed25519_gpu_ms=([\d.]+).*?ton_gpu_ms=([\d.]+)',bench)
        if not m:raise RuntimeError('TOTAL missing in repeat '+str(repeat))
        sec,speed,derive,ed,ton=map(float,m.groups())
        series.append((speed,sec,derive,ed,ton))
        metrics=watch.metrics();gpu_metrics.append(metrics)
        if metrics['power_W'] is not None and metrics['power_W']>0:
         energies.append((args.keys/(metrics['power_W']*sec),metrics['power_W']))
        if metrics['peak_temp_C'] is not None:temps.append(metrics['peak_temp_C'])
        info('[REPEAT RESULT]',name,repeat,round(speed,2),'wallets/s',
             'power',round(metrics['power_W'],1) if metrics['power_W'] is not None else 'N/A','W',
             'peak_temp',metrics['peak_temp_C'] if metrics['peak_temp_C'] is not None else 'N/A','C')
       from statistics import median,mean
       median_speed=median(v[0] for v in series);avg_speed=mean(v[0] for v in series)
       nearest=min(series,key=lambda v:abs(v[0]-median_speed))
       speed,sec,derive,ed,ton=nearest
       row.update(status='VERIFIED',seconds=sec,overall_per_s=speed,derive_ms=derive,ed_ms=ed,ton_ms=ton,
                  repeat_speeds=';'.join(f'{v[0]:.2f}' for v in series),median_per_s=round(median_speed,2),mean_per_s=round(avg_speed,2),
                  mean_power_W=round(mean(x[1] for x in energies),2) if energies else '',
                  peak_temp_C=max(temps) if temps else '',
                  wallets_per_joule=round(mean(x[0] for x in energies),2) if energies else '')
       info('[RESULT]',name,'median',round(median_speed,2),'wallets/s','avg',round(avg_speed,2),
            'wallets/J',row['wallets_per_joule'])
     except Exception as ex:row['status']='FAILED';row['error']=str(ex);info('[FAIL]',name,str(ex));failures+=1
   if row['status'] in ('COMPILE_FAILED',):failures+=1
   w.writerow(row);f.flush()
 info('[DONE]',REPORT)
 try:
  with REPORT.open(encoding='utf-8',newline='') as rf:
   ordered=sorted((r for r in csv.DictReader(rf) if r['status']=='VERIFIED'),
                  key=lambda r:float(r.get('median_per_s') or 0),reverse=True)
  if ordered:
   info('')
   info('='*92)
   info('  V20 GPU BENCHMARK LEADERBOARD  |  higher wallets/s and wallets/J is better')
   info('='*92)
   info(f'{"#":>2}  {"MODEL":<38} {"MEDIAN W/S":>13} {"AVG W":>9} {"MAX C":>7} {"WALLETS/J":>11}')
   for rank,r in enumerate(ordered,1):
    info(f'{rank:>2}  {r["name"]:<38} {float(r["median_per_s"]):>13,.0f} {r["mean_power_W"]:>9} {r["peak_temp_C"]:>7} {r["wallets_per_joule"]:>11}')
   info('='*92)
 except Exception as ex:info('[LEADERBOARD WARNING]',str(ex))
 info('[REFERENCE] V19.2 measured LB3 244898.87/s. 5M x 1 is a fast screening only; finalists require longer repeat measurements.')
 info('[ENERGY] Approximate wallets/J uses sampled board power, not measured wall power')
 if failures:
  info(f'[ERROR] {failures} configuration(s) failed; do not trust GPU speed for these models')
  raise SystemExit(1)
if __name__=='__main__':main()
