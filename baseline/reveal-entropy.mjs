import {entropyToMnemonic} from '@scure/bip39';
import {wordlist} from '@scure/bip39/wordlists/english.js';
let chunks=[];
for await (const chunk of process.stdin)chunks.push(chunk);
const hex=Buffer.concat(chunks).toString('utf8').trim();
if(!/^[0-9a-f]{32}$/.test(hex)) throw Error('Expected 128-bit entropy in stdin');
console.log(entropyToMnemonic(Buffer.from(hex,'hex'),wordlist));
