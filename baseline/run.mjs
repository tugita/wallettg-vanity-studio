import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {entropyToMnemonic,mnemonicToSeedSync,validateMnemonic} from '@scure/bip39';
import {wordlist} from '@scure/bip39/wordlists/english.js';
import {Cell,beginCell,contractAddress} from '@ton/core';

process.chdir(path.dirname(fileURLToPath(import.meta.url)));
const a=process.argv.slice(2);
const opt=(name,def)=>{const at=a.indexOf(name);return at<0?def:a[at+1]};
const number=(name,def,max)=>{const str=opt(name,String(def));const n=Number(str);if(!Number.isSafeInteger(n)||n<1||n>max)throw Error(`Invalid ${name}`);return n};
const suffix=opt('--suffix','TUGITA'),format=opt('--format','UQ'),batch=number('--batch',32768,65536),block=number('--block',128,256),keys=number('--keys',10000,Number.MAX_SAFE_INTEGER);
const testOnly=a.includes('--selftest'),stop=a.includes('--stop-first');
const guiEvents=a.includes('--gui-events');
const searchMode=opt('--search-mode','legacy'),searchPattern=opt('--pattern',suffix),searchPosition=opt('--position','suffix');
const searchCase=opt('--case','strict'),searchMetric=opt('--metric','digits');
const nearMin=Number(opt('--near-min','3')),minimum=Number(opt('--minimum','0'));
if(!['legacy','pattern','metric','mask','char'].includes(searchMode)||!['suffix','prefix','any'].includes(searchPosition)||
 !['strict','insensitive','upper','lower'].includes(searchCase)||
 !['digits','lower','upper','symbols','repeated','run','letters','same_letters','same_digits','same_symbols',
 'dashes','underscores','digit_run','upper_run','lower_run','dash_run','underscore_run','unique',
 'adjacent_pairs','case_alternations','digit_letter_alternations','letter_run','symbol_run',
 'symbol_pairs','same_letters_fold','unique_digits'].includes(searchMetric)||
 !Number.isSafeInteger(nearMin)||nearMin<0||nearMin>12||!Number.isSafeInteger(minimum)||minimum<0||minimum>46||
 (searchMode==='pattern'&&!/^[A-Za-z0-9_-]{1,12}$/.test(searchPattern))||
 (searchMode==='char'&&!/^[A-Za-z0-9_-]$/.test(searchPattern))||
 (searchMode==='mask'&&(!/^[Aa9_?-]{1,12}$/.test(searchPattern)||searchPattern.replaceAll('?','').length===0||nearMin>searchPattern.replaceAll('?','').length))) throw Error('Invalid GUI search options');
const canonPattern=searchCase==='upper'?searchPattern.toUpperCase():searchCase==='lower'?searchPattern.toLowerCase():searchPattern;
const eqchar=(x,y)=>searchCase==='insensitive'?x.toLowerCase()===y.toLowerCase():x===y;
const scorePattern=address=>{
 const starts=searchPosition==='suffix'?[48-canonPattern.length]:searchPosition==='prefix'?[2]:Array.from({length:47-canonPattern.length},(_,i)=>i+2);
 return Math.max(...starts.map(start=>[...canonPattern].filter((c,i)=>eqchar(address[start+i],c)).length));
};
const maskRequired=[...searchPattern].filter(c=>c!=='?').length;
const maskTest=(token,c)=>token==='A'?/[A-Z]/.test(c):token==='a'?/[a-z]/.test(c):token==='9'?/[0-9]/.test(c):c===token;
const scoreMask=address=>{
 const starts=searchPosition==='suffix'?[48-searchPattern.length]:searchPosition==='prefix'?[2]:Array.from({length:47-searchPattern.length},(_,i)=>i+2);
 return Math.max(...starts.map(start=>[...searchPattern].filter((token,i)=>token!=='?'&&maskTest(token,address[start+i])).length));
};
const longestWhere=(body,pred)=>{let best=0,n=0;for(const c of body){n=pred(c)?n+1:0;best=Math.max(best,n);}return best;};
const scoreCharacter=address=>[...address.slice(2)].filter(c=>eqchar(c,canonPattern)).length;
const scoreMetric=address=>{
 const body=address.slice(2),counts={};let run=0,longest=0,adjacentPairs=0,caseAlternations=0,digitLetterAlternations=0,symbolPairs=0;
 for(let i=0;i<body.length;i++){
  const c=body[i],prev=i?body[i-1]:null;
  counts[c]=(counts[c]||0)+1;
  run=prev===c?run+1:1;longest=Math.max(longest,run);
  if(prev!==null){
   adjacentPairs+=Number(prev===c);
   symbolPairs+=Number(prev===c&&(c==='-'||c==='_'));
   caseAlternations+=Number((/[A-Z]/.test(prev)&&/[a-z]/.test(c))||(/[a-z]/.test(prev)&&/[A-Z]/.test(c)));
   digitLetterAlternations+=Number((/[0-9]/.test(prev)&&/[A-Za-z]/.test(c))||(/[A-Za-z]/.test(prev)&&/[0-9]/.test(c)));
  }
 }
 const digits=(body.match(/[0-9]/g)||[]).length,lower=(body.match(/[a-z]/g)||[]).length,upper=(body.match(/[A-Z]/g)||[]).length;
 const dashes=(body.match(/-/g)||[]).length,underscores=(body.match(/_/g)||[]).length;
 const values=Object.entries(counts);
 const freqs=(test,fold=false)=>Math.max(0,...Object.values(values.filter(([c])=>test(c)).reduce((o,[c,n])=>{const key=fold?c.toLowerCase():c;o[key]=(o[key]||0)+n;return o;},{})));
 return ({digits,lower,upper,symbols:dashes+underscores,repeated:Math.max(0,...Object.values(counts)),run:longest,letters:lower+upper,
  same_letters:freqs(c=>/[A-Za-z]/.test(c)),same_digits:freqs(c=>/[0-9]/.test(c)),same_symbols:freqs(c=>/[-_]/.test(c)),
  dashes,underscores,digit_run:longestWhere(body,c=>/[0-9]/.test(c)),upper_run:longestWhere(body,c=>/[A-Z]/.test(c)),
  lower_run:longestWhere(body,c=>/[a-z]/.test(c)),dash_run:longestWhere(body,c=>c==='-'),
  underscore_run:longestWhere(body,c=>c==='_'),unique:new Set(body).size,adjacent_pairs:adjacentPairs,
  case_alternations:caseAlternations,digit_letter_alternations:digitLetterAlternations,
  letter_run:longestWhere(body,c=>/[A-Za-z]/.test(c)),symbol_run:longestWhere(body,c=>c==='-'||c==='_'),
  symbol_pairs:symbolPairs,same_letters_fold:freqs(c=>/[A-Za-z]/.test(c),true),
  unique_digits:new Set([...body].filter(c=>/[0-9]/.test(c))).size})[searchMetric];
};
const archiveFile=opt('--archive-file',null);
const selftestCount=number('--selftest-count',8,256);
if(selftestCount<8)throw Error('Selftest requires at least 8 vectors');
const streams=number('--streams',1,2),edMode=opt('--ed-mode','fused');
if(!['fused','split'].includes(edMode))throw Error('Invalid --ed-mode');
if(a.includes('--cpu-workers'))throw Error('V12 is GPU-only. CPU threads are reserved for nvcc compilation.');
if(!/^[A-Za-z0-9_-]{1,12}$/.test(suffix)||!['EQ','UQ','BOTH'].includes(format)||![64,128,256].includes(block))throw Error('Invalid suffix/format/block');
const bocPath='WalletTrampoline.boc';
if(!fs.existsSync(bocPath))throw Error(`Missing official ${bocPath}; copy it from tg-wallet-contract/contracts`);
const code=Cell.fromBoc(fs.readFileSync(bocPath))[0],codeHash=code.hash().toString('hex'),depth=code.depth();
if(codeHash!=='9149ae51c1e4689710cebf7830297b16acfbadb363a920a537893e7ffeeca768')throw Error(`Trampoline codeHash mismatch: ${codeHash}. Refusing to generate nonstandard addresses`);
const exe=path.resolve(opt('--exe',process.platform==='win32'?'v12.exe':'v12'));if(!fs.existsSync(exe))throw Error(`Missing ${exe}; run build.bat`);
const SU=0x7fff7f11;
function fromEntropy(ent){const mn=entropyToMnemonic(ent,wordlist);if(!validateMnemonic(mn,wordlist))throw Error('BIP39 checksum failed');return mn;}
function derive(words){const seed=Buffer.from(mnemonicToSeedSync(words,''));let I=crypto.createHmac('sha512','ed25519 seed').update(seed).digest();seed.fill(0);
for(const idx of [44,607,0]){const msg=Buffer.alloc(37);I.copy(msg,1,0,32);msg.writeUInt32BE((0x80000000+idx)>>>0,33);const next=crypto.createHmac('sha512',I.subarray(32)).update(msg).digest();I.fill(0);I=next;}
const privateSeed=Buffer.from(I.subarray(0,32));const pkcs8=Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),privateSeed]);
const priv=crypto.createPrivateKey({key:pkcs8,format:'der',type:'pkcs8'});const pub=crypto.createPublicKey(priv).export({format:'der',type:'spki'}).subarray(-32);pkcs8.fill(0);privateSeed.fill(0);I.fill(0);return Buffer.from(pub);}
function walletAddress(pub,fmt){const data=beginCell().storeUint(0,8).storeUint(0,32).storeUint(SU,32).storeBuffer(pub).endCell();const address=contractAddress(0,{code,data});return {address:address.toString({bounceable:fmt==='EQ',urlSafe:true,testOnly:false}),raw:address.hash.toString('hex')};}
const baseArgs=['--codehash',codeHash,'--depth',String(depth),'--suffix',suffix,'--format',format,'--batch',String(batch),'--block',String(block),'--streams',String(streams),'--ed-mode',edMode,'--keys',String(keys),'--log-every',String(number('--log-every',32,100000)),
 '--search-mode',searchMode,'--pattern',searchPattern,'--position',searchPosition,'--case',searchCase,
 '--near-min',String(nearMin),'--metric',searchMetric,'--minimum',String(minimum)];
const run=async(args,handler,setCancel)=>new Promise((resolve,reject)=>{
 const child=spawn(exe,args,{windowsHide:true,stdio:['ignore','pipe','pipe']});if(setCancel)setCancel(()=>child.kill());let pending=Promise.resolve(),stderr='';
 const rl=readline.createInterface({input:child.stdout});rl.on('line',line=>{pending=pending.then(()=>handler(line)).catch(err=>{child.kill();throw err;});});
 child.stderr.on('data',d=>{const s=String(d);stderr+=s;if(stderr.length>16000)stderr=stderr.slice(-16000);process.stderr.write(s);});
 child.once('error',reject);child.once('close',code=>{pending.then(()=>code===0?resolve():reject(Error(`CUDA exited ${code}: ${stderr.slice(-2000)}`))).catch(reject);});
});
const expectedVectorPhrase='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
async function selftest(){const results=[];let gpuDiag=null;
await run([...baseArgs,'--selftest','--selftest-count',String(selftestCount)],async line=>{
 if(line.startsWith('[SELFTEST]')){results.push(Object.fromEntries(line.replace('[SELFTEST] ','').trim().split(' ').map(s=>s.split('='))));}
 else if(line.startsWith('[GPU_DIAG]')){gpuDiag=Object.fromEntries(line.replace('[GPU_DIAG] ','').trim().split(' ').map(s=>s.split('=')));}
 else if(line.startsWith('[START]'))console.log(line);
 else if(line.startsWith('[V201_PROBE') || line.startsWith('[V202_DERIVE') || line.startsWith('[V203_CUDA') || line.startsWith('[FAIL]'))console.log(line);
});
if(!gpuDiag)throw Error('CUDA GPU stage diagnostics missing: recompile V5.1 (build.bat)');
const knownPhrase='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const expectedSha=crypto.createHash('sha512').update('abc').digest('hex');
const expectedBip=crypto.pbkdf2Sync(knownPhrase,'mnemonic',2048,64,'sha512');
let current=crypto.createHmac('sha512','ed25519 seed').update(expectedBip).digest();
for(const ix of [44,607,0]){
 const msg=Buffer.alloc(37);current.copy(msg,1,0,32);
 msg.writeUInt32BE((0x80000000+ix)>>>0,33);
 const next=crypto.createHmac('sha512',current.subarray(32)).update(msg).digest();current.fill(0);current=next;
}
const expectedPriv=Buffer.from(current.subarray(0,32));current.fill(0);
const pkcs8=Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),expectedPriv]);
const expectedPub=crypto.createPublicKey(crypto.createPrivateKey({key:pkcs8,format:'der',type:'pkcs8'})).export({format:'der',type:'spki'}).subarray(-32).toString('hex');
const checks=[['SHA512',gpuDiag.sha512,expectedSha],['PBKDF2-BIP39',gpuDiag.bip39,expectedBip.toString('hex')],['SLIP-0010',gpuDiag.slip10,expectedPriv.toString('hex')],['Ed25519',gpuDiag.ed25519,expectedPub]];
expectedBip.fill(0);expectedPriv.fill(0);pkcs8.fill(0);
for(const [name,actual,expected] of checks){
 if(actual!==expected)throw Error(`CUDA GPU_DIAG FAIL at ${name}: GPU=${actual} CPU=${expected}. STOP; do not search.`);
 console.log(`[GPU_DIAG PASSED] ${name}`);
}
if(results.length!==selftestCount)throw Error(`CUDA selftest expected ${selftestCount} vectors, got ${results.length}`);
for(let i=0;i<results.length;i++){
 const r=results[i];let ent=Buffer.alloc(16);
 if(i>0){const msg=Buffer.alloc(24);msg.write('WTG-V4-TEST-DATA',0,'ascii');msg.writeBigUInt64BE(BigInt(i),16);ent=crypto.createHash('sha256').update(msg).digest().subarray(0,16);}
 const words=fromEntropy(ent);
 if(i===0&&words!==expectedVectorPhrase)throw Error('BIP39 zero-entropy words mismatch');
 const pub=derive(words);const computed=walletAddress(pub,'UQ');
 if(Number(r.index)!==i||r.entropy!==ent.toString('hex')||r.pub!==pub.toString('hex')||r.raw_address_hash!==computed.raw){
  throw Error(`CUDA SELFTEST ${i} mismatch: ${JSON.stringify({index:r.index,entropy:r.entropy,expected_entropy:ent.toString('hex'),pub:r.pub,expected_pub:pub.toString('hex'),raw:r.raw_address_hash,expected_raw:computed.raw})}`);
 }
}
const fingerprint=crypto.createHash('sha256').update(results.map(r=>[r.index,r.entropy,r.pub,r.raw_address_hash].join(':')).join('\n')).digest('hex');
console.log(`[SELFTEST FINGERPRINT] sha256=${fingerprint} vectors=${selftestCount}`);
console.log(`[SELFTEST PASSED] ${selftestCount} different BIP39 + PBKDF2 + SLIP-0010 + Ed25519 + WalletTg test vectors`);
}
await selftest();
if(testOnly)process.exit(0);
fs.mkdirSync('v12_results',{recursive:true});
const outfile=path.join('v12_results','winners.jsonl');
const progressFile=path.join('v12_results','progress.log');
// Geometric waiting-time model: each fresh wallet has approximate p = 64^(-suffixLength).
// Reporting only: never alters candidate generation, crypto checks or CUDA kernels.
const trialsPerHit=Math.pow(64,suffix.length);
const baselinePerSecond=237256.09; // observed 20M-run on RTX 4060 Laptop GPU; updated by live throughput.
const formatDuration=(seconds)=>{
 if(!Number.isFinite(seconds))return 'недоступно';
 if(seconds<60)return `${seconds.toFixed(1)} с`;
 if(seconds<3600)return `${(seconds/60).toFixed(1)} мин`;
 if(seconds<86400)return `${(seconds/3600).toFixed(2)} ч`;
 return `${(seconds/86400).toFixed(2)} сут`;
};
const chanceAfter=(attempts)=>-Math.expm1(-attempts/trialsPerHit);
const reportETA=(speed, checked=null)=>{
 if(!Number.isFinite(speed)||speed<=0)return;
 const expected=trialsPerHit/speed;
 const median=Math.LN2*expected;
 const q90=Math.log(10)*expected;
 const probability=chanceAfter(keys)*100;
 const after=checked===null?'':` checked=${checked} P_already=${(chanceAfter(checked)*100).toFixed(6)}%`;
 console.log(`[ETA] suffix=${suffix} speed=${speed.toFixed(2)}/s mean=${formatDuration(expected)} median50=${formatDuration(median)} p90=${formatDuration(q90)} P_in_${keys}=${probability.toFixed(6)}%${after}`);
};
if(searchMode==='legacy')reportETA(baselinePerSecond);
console.log(`[SEARCH] WalletTg standard subwalletId=0x${SU.toString(16)} codehash=${codeHash} mode=${searchMode} target=${searchMode==='pattern'?canonPattern:searchMode==='mask'?searchPattern:searchMode==='metric'?searchMetric:searchMode==='char'?canonPattern:suffix}`);
if(!guiEvents)console.log('[WARNING] Found 12-word BIP39 secrets saved UNENCRYPTED in v12_results/winners.jsonl');
let valid=0;
await run([...baseArgs,...(stop?['--stop-first']:[]),...(archiveFile?['--archive-file',archiveFile]:[])],async line=>{
 if(line.startsWith('[CANDIDATE]')){
  const fields=Object.fromEntries(line.substring(12).trim().split(' ').map(kv=>kv.split('=')));
  const ent=Buffer.from(fields.entropy,'hex');
  if(ent.length!==16)throw Error('Invalid CUDA candidate entropy');
  const mnemonic=fromEntropy(ent),pub=derive(mnemonic),computed=walletAddress(pub,fields.format);
  if(pub.toString('hex')!==fields.public||computed.raw!==fields.raw||!computed.address.startsWith(fields.format))
   throw Error('Independent GPU match verification failed. Stop immediately.');
  const kind=Number(fields.kind||1),score=Number(fields.score||0);
  if(!Number.isInteger(kind)||!Number.isInteger(score)||kind<1||kind>3||!Number.isSafeInteger(Number(fields.ordinal)))throw Error('Invalid GPU event metadata');
  if(searchMode==='legacy'&&!computed.address.endsWith(suffix))throw Error('Legacy suffix mismatch');
  if(searchMode==='pattern'){
   const check=scorePattern(computed.address);
   if(check!==score||![1,2].includes(kind)||(kind===1)!==(check===canonPattern.length)||(kind===2 && !(check>=nearMin&&check<canonPattern.length)))
    throw Error('GPU pattern score mismatch');
  }
  if(searchMode==='mask'){
   const check=scoreMask(computed.address);
   if(check!==score||![1,2].includes(kind)||(kind===1)!==(check===maskRequired)||(kind===2&&!(check>=nearMin&&check<maskRequired)))
    throw Error('GPU mask score mismatch');
  }
  if(searchMode==='char'){
   const check=scoreCharacter(computed.address);
   if(check!==score||![1,3].includes(kind)||(kind===1 && !(minimum>0&&score>=minimum))||(kind===3 && minimum!==0))
    throw Error('GPU character count mismatch');
  }
  if(searchMode==='metric'){
   const check=scoreMetric(computed.address);
   if(check!==score||![1,3].includes(kind)||(kind===1 && !(minimum>0&&score>=minimum))||(kind===3 && minimum!==0))
    throw Error('GPU metric score mismatch');
  }
  if(guiEvents){
   // Do not print mnemonic or write unencrypted secrets to disk in GUI mode.
   // Only this pipe carries entropy; GUI protects it with Windows DPAPI.
   console.log('[VERIFIED_EVENT] '+JSON.stringify({utc:new Date().toISOString(),address:computed.address,
    entropy:ent.toString('hex'),kind,score,ordinal:fields.ordinal,format:fields.format}));
   valid++;
  }else{
  const winner={utc:new Date().toISOString(),address:computed.address,format:fields.format,mnemonic,
   publicKey:fields.public,subwalletId:SU,codeHash,workchain:0,
   derivation:"BIP39 / SLIP-0010 m/44'/607'/0'",ordinal:fields.ordinal,
   verification:'@scure/bip39 + Node crypto + @ton/core independent'};
  fs.appendFileSync(outfile,JSON.stringify(winner)+'\n',{mode:0o600});
  valid++;console.log(`[VERIFIED FOUND] ${computed.address} stored at ${outfile}`);
  }
 }else{
  console.log(line);
  if(line.startsWith('[PROGRESS]')||line.startsWith('[TOTAL]')){
   fs.appendFileSync(progressFile,new Date().toISOString()+' '+line+'\n');
   const speedMatch=line.match(/(?:overall_per_s|speed)=([0-9]+(?:\.[0-9]+)?)/);
   const checkedMatch=line.match(/(?:checked|keys)=([0-9]+)(?:\/|\s)/);
   if(speedMatch&&searchMode==='legacy')reportETA(Number(speedMatch[1]),checkedMatch?Number(checkedMatch[1]):null);
  }
 }
});
console.log(`[FINISHED] independently verified winners=${valid}`+(guiEvents?' (secrets sent to GUI for DPAPI protection)':`; file=${outfile}`));
