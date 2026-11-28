// Independent verifier for the raw-key test mode.
// Receives candidate seeds from raw_search.exe, re-derives the Ed25519 public key
// with Node/OpenSSL, rebuilds both TON addresses with @ton/core, re-applies the
// full filter (pattern / mask / character / record metric, exact and near) and only
// then prints [VERIFIED_EVENT] for the GUI.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {Cell, beginCell, contractAddress} from '@ton/core';

process.chdir(path.dirname(fileURLToPath(import.meta.url)));
const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(name); return i < 0 ? def : argv[i + 1]; };
const exe = path.resolve(opt('--exe', 'raw_search.exe'));
const searchMode = opt('--search-mode', 'pattern');
const searchPattern = opt('--pattern', 'TUGITA');
const searchPosition = opt('--position', 'suffix');
const searchCase = opt('--case', 'strict');
const searchMetric = opt('--metric', 'digits');
const searchFormat = opt('--format', 'BOTH');
const keys = opt('--keys', '2000000');
const minimum = Number(opt('--minimum', '0'));
const nearMin = Number(opt('--near-min', '0'));
const selftest = Number(opt('--selftest', '0'));

const bocPath = 'WalletTrampoline.boc';
if (!fs.existsSync(bocPath)) throw Error(`Missing ${bocPath}`);
const code = Cell.fromBoc(fs.readFileSync(bocPath))[0];
const codeHash = code.hash().toString('hex');
const depth = code.depth();
if (codeHash !== '9149ae51c1e4689710cebf7830297b16acfbadb363a920a537893e7ffeeca768') {
  throw Error(`Trampoline codeHash mismatch: ${codeHash}`);
}
const SU = 0x7fff7f11;

const canonPattern = searchCase === 'upper' ? searchPattern.toUpperCase()
  : searchCase === 'lower' ? searchPattern.toLowerCase() : searchPattern;
const eqchar = (x, y) => searchCase === 'insensitive' ? x.toLowerCase() === y.toLowerCase() : x === y;
const scorePattern = address => {
  const starts = searchPosition === 'suffix' ? [48 - canonPattern.length]
    : searchPosition === 'prefix' ? [2]
    : Array.from({length: 47 - canonPattern.length}, (_, i) => i + 2);
  return Math.max(...starts.map(start => [...canonPattern].filter((c, i) => eqchar(address[start + i], c)).length));
};
const maskRequired = [...searchPattern].filter(c => c !== '?').length;
const maskTest = (token, c) => token === 'A' ? /[A-Z]/.test(c) : token === 'a' ? /[a-z]/.test(c)
  : token === '9' ? /[0-9]/.test(c) : c === token;
const scoreMask = address => {
  const starts = searchPosition === 'suffix' ? [48 - searchPattern.length]
    : searchPosition === 'prefix' ? [2]
    : Array.from({length: 47 - searchPattern.length}, (_, i) => i + 2);
  return Math.max(...starts.map(start => [...searchPattern].filter((token, i) => token !== '?' && maskTest(token, address[start + i])).length));
};
const scoreCharacter = address => [...address.slice(2)].filter(c => eqchar(c, canonPattern)).length;
// Record metrics, identical to run.mjs (26 stable IDs).
const longestWhere = (body, pred) => { let best = 0, n = 0; for (const c of body) { n = pred(c) ? n + 1 : 0; best = Math.max(best, n); } return best; };
const scoreMetric = address => {
  const body = address.slice(2), counts = {};
  let run = 0, longest = 0, adjacentPairs = 0, caseAlternations = 0, digitLetterAlternations = 0, symbolPairs = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i], prev = i ? body[i - 1] : null;
    counts[c] = (counts[c] || 0) + 1;
    run = prev === c ? run + 1 : 1; longest = Math.max(longest, run);
    if (prev !== null) {
      adjacentPairs += Number(prev === c);
      symbolPairs += Number(prev === c && (c === '-' || c === '_'));
      caseAlternations += Number((/[A-Z]/.test(prev) && /[a-z]/.test(c)) || (/[a-z]/.test(prev) && /[A-Z]/.test(c)));
      digitLetterAlternations += Number((/[0-9]/.test(prev) && /[A-Za-z]/.test(c)) || (/[A-Za-z]/.test(prev) && /[0-9]/.test(c)));
    }
  }
  const digits = (body.match(/[0-9]/g) || []).length, lower = (body.match(/[a-z]/g) || []).length, upper = (body.match(/[A-Z]/g) || []).length;
  const dashes = (body.match(/-/g) || []).length, underscores = (body.match(/_/g) || []).length;
  const values = Object.entries(counts);
  const freqs = (test, fold = false) => Math.max(0, ...Object.values(values.filter(([c]) => test(c)).reduce((o, [c, n]) => { const key = fold ? c.toLowerCase() : c; o[key] = (o[key] || 0) + n; return o; }, {})));
  return ({digits, lower, upper, symbols: dashes + underscores, repeated: Math.max(0, ...Object.values(counts)), run: longest, letters: lower + upper,
    same_letters: freqs(c => /[A-Za-z]/.test(c)), same_digits: freqs(c => /[0-9]/.test(c)), same_symbols: freqs(c => /[-_]/.test(c)),
    dashes, underscores, digit_run: longestWhere(body, c => /[0-9]/.test(c)), upper_run: longestWhere(body, c => /[A-Z]/.test(c)),
    lower_run: longestWhere(body, c => /[a-z]/.test(c)), dash_run: longestWhere(body, c => c === '-'),
    underscore_run: longestWhere(body, c => c === '_'), unique: new Set(body).size, adjacent_pairs: adjacentPairs,
    case_alternations: caseAlternations, digit_letter_alternations: digitLetterAlternations,
    letter_run: longestWhere(body, c => /[A-Za-z]/.test(c)), symbol_run: longestWhere(body, c => c === '-' || c === '_'),
    symbol_pairs: symbolPairs, same_letters_fold: freqs(c => /[A-Za-z]/.test(c), true),
    unique_digits: new Set([...body].filter(c => /[0-9]/.test(c))).size})[searchMetric];
};

function pubFromSeed(seedHex) {
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]);
  const priv = crypto.createPrivateKey({key: pkcs8, format: 'der', type: 'pkcs8'});
  return Buffer.from(crypto.createPublicKey(priv).export({format: 'der', type: 'spki'}).subarray(-32));
}
function addressOf(pub, fmt) {
  const data = beginCell().storeUint(0, 8).storeUint(0, 32).storeUint(SU, 32).storeBuffer(pub).endCell();
  const address = contractAddress(0, {code, data});
  return {address: address.toString({bounceable: fmt === 'EQ', urlSafe: true, testOnly: false}),
          raw: address.hash.toString('hex')};
}
function verifyDerivation(f) {
  const pub = pubFromSeed(f.seed);
  if (pub.toString('hex') !== f.pub) throw Error(`public key mismatch for seed ${f.seed}`);
  const uq = addressOf(pub, 'UQ');
  if (uq.raw !== f.raw) throw Error(`address hash mismatch for seed ${f.seed}`);
  return {pub, uq};
}
function verifyCandidate(f) {
  const {pub} = verifyDerivation(f);
  const built = addressOf(pub, f.format);
  const kind = Number(f.kind), score = Number(f.score);
  if (searchMode === 'metric') {
    const check = scoreMetric(built.address);
    if (check !== score) throw Error(`metric mismatch: gpu=${score} host=${check}`);
    if (![1, 3].includes(kind)) throw Error('metric kind invalid');
    if (kind === 1 && !(minimum > 0 && check >= minimum)) throw Error('metric threshold mismatch');
    if (kind === 3 && minimum !== 0) throw Error('metric record with threshold');
    return built.address;
  }
  if (searchMode === 'char') {
    const check = scoreCharacter(built.address);
    if (check !== score) throw Error(`char mismatch: gpu=${score} host=${check}`);
    if (![1, 3].includes(kind)) throw Error('char kind invalid');
    if (kind === 1 && !(minimum > 0 && check >= minimum)) throw Error('char threshold mismatch');
    if (kind === 3 && minimum !== 0) throw Error('char record with threshold');
    return built.address;
  }
  const check = searchMode === 'mask' ? scoreMask(built.address) : scorePattern(built.address);
  const required = searchMode === 'mask' ? maskRequired : canonPattern.length;
  if (check !== score) throw Error(`score mismatch: gpu=${score} host=${check}`);
  if (![1, 2].includes(kind)) throw Error('kind invalid');
  if ((kind === 1) !== (check === required)) throw Error('exact kind mismatch');
  if (kind === 2 && !(check >= nearMin && check < required)) throw Error('near kind mismatch');
  return built.address;
}

const args = ['--codehash', codeHash, '--depth', String(depth), '--search-mode', searchMode,
  '--pattern', searchPattern, '--position', searchPosition, '--case', searchCase,
  '--metric', searchMetric, '--format', searchFormat,
  '--minimum', String(minimum), '--near-min', String(nearMin)];
if (selftest) args.push('--selftest', String(selftest));
else args.push('--keys', keys);
if (!fs.existsSync(exe)) throw Error(`Missing ${exe}; build it with BUILD_RAW.cmd`);

const child = spawn(exe, args, {windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});
let pending = Promise.resolve();
let verified = 0, checkedSelftest = 0;
const rl = readline.createInterface({input: child.stdout});
rl.on('line', line => {
  pending = pending.then(() => {
    if (line.startsWith('[CANDIDATE] ')) {
      const f = Object.fromEntries(line.slice(12).trim().split(' ').map(kv => kv.split('=')));
      const address = verifyCandidate(f);
      verified++;
      console.log('[VERIFIED_EVENT] ' + JSON.stringify({
        utc: new Date().toISOString(), address, seed: f.seed, kind: Number(f.kind),
        score: Number(f.score), ordinal: Number(f.ordinal), format: f.format,
      }));
    } else if (line.startsWith('[SELFTEST] ')) {
      const f = Object.fromEntries(line.slice(11).trim().split(' ').map(kv => kv.split('=')));
      verifyDerivation(f);
      checkedSelftest++;
      console.log(`[RAW_SELFTEST] index=${f.index} PASS`);
    } else if (line.startsWith('[START]') || line.startsWith('[PROGRESS]') || line.startsWith('[TOTAL]')) {
      console.log(line);
    }
  }).catch(err => {
    console.error('[FAIL] ' + err.message);
    process.exitCode = 1;
    child.kill();
  });
});
child.stderr.on('data', d => process.stderr.write(String(d)));
child.on('close', code2 => {
  pending.then(() => {
    if (checkedSelftest) console.log(`[RAW_SELFTEST PASSED] ${checkedSelftest} independent keys`);
    console.log(`[FINISHED] verified=${verified} exit=${code2}`);
    if (code2 !== 0) process.exitCode = code2;
  }).catch(() => {});
});
